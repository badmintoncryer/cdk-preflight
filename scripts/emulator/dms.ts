/**
 * emulator-sweep の AWS DMS ファミリー（AWS::DMS::Endpoint / ReplicationSubnetGroup / Certificate / EventSubscription）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの VPC とサブネットをエミュレータの EC2 に作り（エミュレータの
 * CreateReplicationSubnetGroup はサブネットを引く。無い ID は InvalidSubnet、2026-12-18 に実測）、SNS トピックを作ってから、
 * 証明書を ImportCertificate、サブネットグループを CreateReplicationSubnetGroup、エンドポイントを CreateEndpoint、
 * イベント購読を CreateEventSubscription で論理 ID 順に作る。受理されたら DescribeCertificates / DescribeReplicationSubnetGroups /
 * DescribeEndpoints / DescribeEventSubscriptions で往復を確かめ、逆順に消す。
 *
 * レプリケーションインスタンス、タスク、サーバーレスのレプリケーション設定は課金されるうえ、このファミリーのルールは
 * 使わないので写さない（MapperError）。データプロバイダー、インスタンスプロファイル、移行プロジェクトもルールが無いので写さない。
 *
 * CloudFormation のレジストリスキーマ（aws-dms-*.json）と SDK のモデル（@aws-sdk/client-database-migration-service の
 * Create*Message）を 2026-12-18 に突き合わせた。名前はすべて同じ（PascalCase）。違いは:
 *   - エンドポイントの *Settings（MySqlSettings、S3Settings など 20 種）は中の名前と既定値がエンジンごとに違うので写さない
 *     （MapperError。このファミリーのテンプレートは使っていない）。
 *   - CertificateWallet は CloudFormation では base64 の文字列、API ではバイナリ（Uint8Array に戻して送る）。
 *   - 識別子（EndpointIdentifier / ReplicationSubnetGroupIdentifier / CertificateIdentifier / SubscriptionName）が書かれて
 *     いなければ CloudFormation と同じく名前を作る。書かれていればそのまま送る（呼ぶたびに消すので重ならない。書式と長さの
 *     検査を残すため変えない）。EndpointIdentifier と ReplicationSubnetGroupIdentifier の空文字は、CloudFormation が書かれていないのと同じに扱うので名前を作る。
 *   - AWS::IAM::Role（dms-vpc-role）と AWS::SNS::TopicPolicy は作らない（項目名だけ確かめる）。エミュレータは dms-vpc-role を
 *     見ず、CreateEventSubscription は未実装。
 * スキーマに無い項目、Ref / Fn::GetAtt / Fn::Select+Fn::GetAZs 以外の組み込み関数、Condition、ほかのリソースタイプは MapperError。
 *
 * エミュレータ 1.0.1111 は ImportCertificate（DescribeCertificates も）、CreateEventSubscription、DescribeEndpointTypes を実装していない（NotImplemented）。
 * その段で止まった呼び出しは emulator-501 の inconclusive になる。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateEndpointCommand, CreateEventSubscriptionCommand, CreateReplicationSubnetGroupCommand,
  DatabaseMigrationServiceClient, DeleteCertificateCommand, DeleteEndpointCommand, DeleteEventSubscriptionCommand,
  DeleteReplicationSubnetGroupCommand, DescribeCertificatesCommand, DescribeEndpointsCommand, DescribeEventSubscriptionsCommand,
  DescribeReplicationSubnetGroupsCommand, ImportCertificateCommand,
} from '@aws-sdk/client-database-migration-service';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateSubnetCommand, CreateVpcCommand, DeleteSubnetCommand, DeleteVpcCommand, EC2Client } from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTopicCommand, DeleteTopicCommand, SNSClient } from '@aws-sdk/client-sns';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';

// ---------------------------------------------------------------- constants

export const ENDPOINT = 'AWS::DMS::Endpoint';
export const SUBNET_GROUP = 'AWS::DMS::ReplicationSubnetGroup';
export const CERTIFICATE = 'AWS::DMS::Certificate';
export const EVENT_SUB = 'AWS::DMS::EventSubscription';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const ROLE = 'AWS::IAM::Role';
const TOPIC = 'AWS::SNS::Topic';
const TOPIC_POLICY = 'AWS::SNS::TopicPolicy';

/** エンドポイントの書ける項目のうち、API へそのまま写すもの（ExternalId / EndpointArn は読み取り専用）。 */
export const ENDPOINT_FIELDS: readonly string[] = [
  'CertificateArn', 'DatabaseName', 'EndpointIdentifier', 'EndpointType', 'EngineName', 'ExtraConnectionAttributes', 'KmsKeyId',
  'Password', 'Port', 'ResourceIdentifier', 'ServerName', 'SslMode', 'Tags', 'Username',
];
/** エンジンごとの設定。中の名前と既定値がエンジンごとに違うので写さない。 */
export const ENDPOINT_SETTINGS: readonly string[] = [
  'DocDbSettings', 'DynamoDbSettings', 'ElasticsearchSettings', 'GcpMySQLSettings', 'IbmDb2Settings', 'KafkaSettings', 'KinesisSettings',
  'MicrosoftSqlServerSettings', 'MongoDbSettings', 'MySqlSettings', 'NeptuneSettings', 'OracleSettings', 'PostgreSqlSettings',
  'RedisSettings', 'RedshiftSettings', 'S3Settings', 'SybaseSettings',
];
export const SUBNET_GROUP_FIELDS: readonly string[] = ['ReplicationSubnetGroupDescription', 'ReplicationSubnetGroupIdentifier', 'SubnetIds', 'Tags'];
export const CERTIFICATE_FIELDS: readonly string[] = ['CertificateIdentifier', 'CertificatePem', 'CertificateWallet'];
export const EVENT_SUB_FIELDS: readonly string[] = ['Enabled', 'EventCategories', 'SnsTopicArn', 'SourceIds', 'SourceType', 'SubscriptionName', 'Tags'];
const PREREQ_FIELDS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['CidrBlock', 'EnableDnsHostnames', 'EnableDnsSupport', 'Tags'],
  [SUBNET]: ['AvailabilityZone', 'CidrBlock', 'Tags', 'VpcId'],
  [ROLE]: ['AssumeRolePolicyDocument', 'Description', 'ManagedPolicyArns', 'Path', 'Policies', 'RoleName', 'Tags'],
  [TOPIC]: ['DisplayName', 'KmsMasterKeyId', 'Tags', 'TopicName'],
  [TOPIC_POLICY]: ['PolicyDocument', 'Topics'],
};
const PREREQ_ORDER = [VPC, SUBNET, TOPIC, TOPIC_POLICY, ROLE];
/** Ref で読める値（Ref と同じ値になる Fn::GetAtt の属性）。 */
const REF_ATTR: Readonly<Record<string, string>> = { [VPC]: 'VpcId', [SUBNET]: 'SubnetId', [TOPIC]: 'TopicArn', [CERTIFICATE]: 'CertificateArn' };
/** Fn::GetAZs '' の並び（us-east-1 の AZ。Fn::Select の添え字を名前に直す）。 */
export const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));
const token = (id: string) => `\${cdkpf:ref:${id}}`;
const TOKEN_RE = /\$\{cdkpf:ref:([^}]+)\}/g;

// ---------------------------------------------------------------- mapper

type Resources = Record<string, any>;

/** 文字列の値。Ref / Fn::GetAtt はテンプレートの VPC・サブネット・トピック・証明書だけトークンにする。 */
function str(v: unknown, where: string, resources: Resources): string {
  if (isObj(v) && Object.keys(v).length === 1) {
    if (typeof v.Ref === 'string') {
      const t = resources[v.Ref]?.Type;
      if (t === undefined || !(t in REF_ATTR)) throw new MapperError(`${where}: Ref to ${v.Ref} is not supported`);
      return token(v.Ref);
    }
    const ga = v['Fn::GetAtt'];
    if (ga !== undefined) {
      const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
      const t = resources[id]?.Type;
      if (t === undefined || REF_ATTR[t] !== attr) throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} is not supported`);
      return token(id);
    }
  }
  if (intrinsic(v)) throw new MapperError(`${where}: intrinsic functions are not supported`);
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

function integer(v: unknown, where: string): number {
  if (intrinsic(v)) throw new MapperError(`${where}: intrinsic functions are not supported`);
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (intrinsic(v)) throw new MapperError(`${where}: intrinsic functions are not supported`);
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

function list(v: unknown, where: string, resources: Resources): string[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((x, i) => str(x, `${where}[${i}]`, resources));
}

/** Tags はどの API も {Key, Value} の配列のまま。 */
function tags(v: unknown, where: string): { Key: string; Value: string }[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((t, i) => {
    if (!isObj(t) || Object.keys(t).some((x) => x !== 'Key' && x !== 'Value')) throw new MapperError(`${where}[${i}]: not a {Key, Value} tag`);
    return { Key: str(t.Key, `${where}[${i}].Key`, {}), Value: str(t.Value ?? '', `${where}[${i}].Value`, {}) };
  });
}

/** サブネットの AZ: 文字列か、Fn::Select [i, Fn::GetAZs ''] / { Ref: AWS::Region }。 */
export function availabilityZone(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  const sel = isObj(v) ? v['Fn::Select'] : undefined;
  if (Array.isArray(sel) && sel.length === 2 && isObj(sel[1]) && Object.keys(sel[1]).length === 1) {
    const g = sel[1]['Fn::GetAZs'];
    const i = Number(sel[0]);
    if ((g === '' || (isObj(g) && g.Ref === 'AWS::Region')) && Number.isInteger(i) && i >= 0 && i < AZS.length) return AZS[i];
  }
  throw new MapperError(`${where}: only a literal or Fn::Select over Fn::GetAZs is supported`);
}

function checkFields(p: unknown, fields: readonly string[], where: string): Record<string, any> {
  const props = p === undefined ? {} : p;
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  const unknown = Object.keys(props).filter((k) => !fields.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  return props;
}

export interface Call {
  readonly logicalId: string;
  readonly input: Record<string, unknown>;
}
export interface Prereq extends Call { readonly type: string }
export interface DmsApiInput {
  readonly prereqs: Prereq[];
  readonly certificates: Call[];
  readonly subnetGroups: Call[];
  readonly endpoints: Call[];
  readonly eventSubscriptions: Call[];
}

/** 書かれていない名前の代わり（CloudFormation はスタック名と乱数から作る）。 */
export const generatedName = (logicalId: string) => `\${cdkpf:name:${logicalId}}`;

export function mapEndpoint(props: unknown, logicalId: string, resources: Resources = {}): Call {
  const where = `${logicalId}.Properties`;
  const p = checkFields(props, [...ENDPOINT_FIELDS, ...ENDPOINT_SETTINGS], where);
  const input: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    const at = `${where}.${k}`;
    if (ENDPOINT_SETTINGS.includes(k)) throw new MapperError(`${at}: engine settings are not mapped`);
    if (k === 'Port') input.Port = integer(v, at);
    else if (k === 'Tags') input.Tags = tags(v, at);
    else if (k === 'EndpointIdentifier' || k === 'EndpointType' || k === 'EngineName') input[k] = str(v, at, {});
    else input[k] = str(v, at, resources);
  }
  // 空文字は書かれていないのと同じ（bench 2026-12-18 us-east-1: EndpointIdentifier "" のスタックは CREATE_COMPLETE）
  if (input.EndpointIdentifier === undefined || input.EndpointIdentifier === '') input.EndpointIdentifier = generatedName(logicalId);
  return { logicalId, input };
}

export function mapSubnetGroup(props: unknown, logicalId: string, resources: Resources = {}): Call {
  const where = `${logicalId}.Properties`;
  const p = checkFields(props, SUBNET_GROUP_FIELDS, where);
  const input: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    const at = `${where}.${k}`;
    if (k === 'SubnetIds') input.SubnetIds = list(v, at, resources);
    else if (k === 'Tags') input.Tags = tags(v, at);
    else input[k] = str(v, at, {});
  }
  // 空文字は書かれていないのと同じに扱われる: CloudFormation は名前を作って送る（bench 2026-12-18 us-east-1: "" のスタックは
  // 識別子の検査を通り、dms-vpc-role の検査で落ちた。API に "" を送ると must not be blank で拒否される）
  if (input.ReplicationSubnetGroupIdentifier === undefined || input.ReplicationSubnetGroupIdentifier === '') {
    input.ReplicationSubnetGroupIdentifier = generatedName(logicalId);
  }
  return { logicalId, input };
}

export function mapCertificate(props: unknown, logicalId: string): Call {
  const where = `${logicalId}.Properties`;
  const p = checkFields(props, CERTIFICATE_FIELDS, where);
  const input: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    const at = `${where}.${k}`;
    const s = str(v, at, {});
    // CloudFormation の CertificateWallet は base64 の文字列、API はバイナリ
    input[k] = k === 'CertificateWallet' ? Buffer.from(s, 'base64').toString('base64') : s;
  }
  if (input.CertificateIdentifier === undefined) input.CertificateIdentifier = generatedName(logicalId);
  return { logicalId, input };
}

export function mapEventSubscription(props: unknown, logicalId: string, resources: Resources = {}): Call {
  const where = `${logicalId}.Properties`;
  const p = checkFields(props, EVENT_SUB_FIELDS, where);
  const input: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    const at = `${where}.${k}`;
    if (k === 'Enabled') input.Enabled = bool(v, at);
    else if (k === 'EventCategories' || k === 'SourceIds') input[k] = list(v, at, resources);
    else if (k === 'Tags') input.Tags = tags(v, at);
    else input[k] = str(v, at, resources);
  }
  if (input.SubscriptionName === undefined) input.SubscriptionName = generatedName(logicalId);
  return { logicalId, input };
}

function mapPrereq(type: string, props: unknown, logicalId: string, resources: Resources): Prereq {
  const where = `${logicalId}.Properties`;
  const p = checkFields(props, PREREQ_FIELDS[type], where);
  const input: Record<string, unknown> = {};
  // 作らない: エミュレータは dms-vpc-role を見ず、イベント購読（CreateEventSubscription）は未実装でトピックポリシーを読む段まで行かない
  if (type === ROLE || type === TOPIC_POLICY) return { logicalId, type, input };
  for (const [k, v] of Object.entries(p)) {
    if (k === 'Tags' || k.startsWith('EnableDns') || k === 'DisplayName') continue;
    input[k] = k === 'AvailabilityZone' ? availabilityZone(v, `${where}.${k}`) : str(v, `${where}.${k}`, resources);
  }
  return { logicalId, type, input };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

export function toApiInput(template: any): DmsApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Resources = template.Resources;
  const out: DmsApiInput = { prereqs: [], certificates: [], subnetGroups: [], endpoints: [], eventSubscriptions: [] };
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const d = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    for (const x of d) if (typeof x !== 'string' || !resources[x]) throw new MapperError(`${id}.DependsOn: ${JSON.stringify(x)} is not a resource`);
    if (r.Type === ENDPOINT) out.endpoints.push(mapEndpoint(r.Properties, id, resources));
    else if (r.Type === SUBNET_GROUP) out.subnetGroups.push(mapSubnetGroup(r.Properties, id, resources));
    else if (r.Type === CERTIFICATE) out.certificates.push(mapCertificate(r.Properties, id));
    else if (r.Type === EVENT_SUB) out.eventSubscriptions.push(mapEventSubscription(r.Properties, id, resources));
    else if (PREREQ_FIELDS[r.Type]) out.prereqs.push(mapPrereq(r.Type, r.Properties, id, resources));
    else throw new MapperError(`${id}: resource type ${r.Type} is not mapped`);
  }
  if (!out.endpoints.length && !out.subnetGroups.length && !out.certificates.length && !out.eventSubscriptions.length) {
    throw new MapperError(`no ${ENDPOINT}, ${SUBNET_GROUP}, ${CERTIFICATE} or ${EVENT_SUB}`);
  }
  out.prereqs.sort((a, b) => PREREQ_ORDER.indexOf(a.type) - PREREQ_ORDER.indexOf(b.type) || a.logicalId.localeCompare(b.logicalId));
  return out;
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, refs: Readonly<Record<string, string>>): T {
  const walk = (x: unknown): unknown => {
    if (Array.isArray(x)) return x.map(walk);
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
    if (typeof x !== 'string') return x;
    return x.replace(TOKEN_RE, (m, id: string) => {
      const r = refs[id];
      if (r === undefined) throw new MapperError(`unresolved ${m}`);
      return r;
    });
  };
  return walk(v) as T;
}

/** 生成名のトークンを実際の名前に（DMS の識別子の書式に合わせ、英字で始めて英数字とハイフンだけにする）。 */
export function fillNames<T extends Record<string, unknown>>(input: T, key: string, logicalId: string, hex: string): T {
  if (input[key] !== generatedName(logicalId)) return input;
  const base = logicalId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 24) || 'r';
  return { ...input, [key]: `cdkpf-${base}-${hex}` };
}

// ---------------------------------------------------------------- round trip

const lc = (v: unknown) => String(v).toLowerCase();

/** 送った入力のうち、Describe が違う値で返した（または返さなかった）項目。 */
export function endpointRoundTrip(sent: Record<string, unknown>, got: any, at = ''): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(sent)) {
    if (k === 'Password' || k === 'Tags' || k === 'KmsKeyId' || k === 'ResourceIdentifier' || k === 'ExtraConnectionAttributes') continue;
    const g = got?.[k];
    if (g === undefined) { out.push(`${at}${k}: missing in Describe response`); continue; }
    // DMS は識別子・種類・エンジンを大文字小文字を変えて返す（EndpointType は SOURCE）
    const same = ['EndpointIdentifier', 'EndpointType', 'EngineName'].includes(k) ? lc(g) === lc(v) : g === v;
    if (!same) out.push(`${at}${k}: submitted ${JSON.stringify(v)} != returned ${JSON.stringify(g)}`);
  }
  return out;
}

export function subnetGroupRoundTrip(sent: Record<string, unknown>, got: any, at = ''): string[] {
  const out: string[] = [];
  if (lc(got?.ReplicationSubnetGroupIdentifier) !== lc(sent.ReplicationSubnetGroupIdentifier)) {
    out.push(`${at}ReplicationSubnetGroupIdentifier: submitted ${JSON.stringify(sent.ReplicationSubnetGroupIdentifier)} != returned ${JSON.stringify(got?.ReplicationSubnetGroupIdentifier)}`);
  }
  if (sent.ReplicationSubnetGroupDescription !== undefined && got?.ReplicationSubnetGroupDescription !== sent.ReplicationSubnetGroupDescription) {
    out.push(`${at}ReplicationSubnetGroupDescription: submitted ${JSON.stringify(sent.ReplicationSubnetGroupDescription)} != returned ${JSON.stringify(got?.ReplicationSubnetGroupDescription)}`);
  }
  const want = [...new Set((sent.SubnetIds as string[] | undefined) ?? [])].sort();
  const have = [...new Set(((got?.Subnets ?? []) as any[]).map((s) => String(s.SubnetIdentifier)))].sort();
  if (JSON.stringify(want) !== JSON.stringify(have)) out.push(`${at}SubnetIds: submitted ${JSON.stringify(want)} != returned ${JSON.stringify(have)}`);
  return out;
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly dms: DatabaseMigrationServiceClient; readonly ec2: EC2Client; readonly sns: SNSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { dms: new DatabaseMigrationServiceClient(clientConfig(conn)), ec2: new EC2Client(clientConfig(conn)), sns: new SNSClient(clientConfig(conn)) };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

const filter = (name: string, value: string) => ({ Filters: [{ Name: name, Values: [value] }] });

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: DmsApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { dms, ec2, sns } = clients(conn);
  const hex = randomBytes(4).toString('hex');
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/Quota|this emulator holds at most|has no room/.test(`${se.code} ${se.message}`)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    if (/AlreadyExists/.test(se.code)) return fail(`${stage} (name taken)`, e);
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const refs: Record<string, string> = {};
  const mismatches: string[] = [];
  try {
    for (const p of input.prereqs) {
      if (p.type === ROLE || p.type === TOPIC_POLICY) continue;
      let send: Record<string, any>;
      try { send = replaceTokens(p.input, refs); } catch (e) { return fail('tokens', e); }
      try {
        if (p.type === VPC) {
          const id = String((await ec2.send(new CreateVpcCommand({ CidrBlock: send.CidrBlock }))).Vpc?.VpcId);
          cleanup.push(() => ec2.send(new DeleteVpcCommand({ VpcId: id })));
          refs[p.logicalId] = id;
        } else if (p.type === SUBNET) {
          const id = String((await ec2.send(new CreateSubnetCommand({ VpcId: send.VpcId, CidrBlock: send.CidrBlock, AvailabilityZone: send.AvailabilityZone }))).Subnet?.SubnetId);
          cleanup.push(() => ec2.send(new DeleteSubnetCommand({ SubnetId: id })));
          refs[p.logicalId] = id;
        } else {
          const attrs: Record<string, string> = {};
          if (send.KmsMasterKeyId !== undefined) attrs.KmsMasterKeyId = send.KmsMasterKeyId;
          const arn = String((await sns.send(new CreateTopicCommand({ Name: `cdkpf-${p.logicalId.toLowerCase()}-${hex}`, Attributes: attrs }))).TopicArn);
          cleanup.push(() => sns.send(new DeleteTopicCommand({ TopicArn: arn })));
          refs[p.logicalId] = arn;
        }
      } catch (e) {
        return fail(`prereq ${p.type} ${p.logicalId}`, e);
      }
    }
    for (const c of input.certificates) {
      const send = fillNames(c.input, 'CertificateIdentifier', c.logicalId, hex);
      let arn: string;
      try {
        const wallet = send.CertificateWallet === undefined ? undefined : Buffer.from(String(send.CertificateWallet), 'base64');
        arn = String((await dms.send(new ImportCertificateCommand({ ...(send as any), CertificateWallet: wallet }))).Certificate?.CertificateArn);
      } catch (e) {
        return reject(e, `create certificate ${c.logicalId}`);
      }
      cleanup.push(() => dms.send(new DeleteCertificateCommand({ CertificateArn: arn })));
      refs[c.logicalId] = arn;
      try {
        const got = (await dms.send(new DescribeCertificatesCommand(filter('certificate-arn', arn)))).Certificates?.[0];
        if (lc(got?.CertificateIdentifier) !== lc(send.CertificateIdentifier)) mismatches.push(`${c.logicalId}.CertificateIdentifier: returned ${JSON.stringify(got?.CertificateIdentifier)}`);
      } catch (e) {
        return fail('describe certificate', e);
      }
    }
    for (const g of input.subnetGroups) {
      let send: Record<string, unknown>;
      try { send = replaceTokens(fillNames(g.input, 'ReplicationSubnetGroupIdentifier', g.logicalId, hex), refs); } catch (e) { return fail('tokens', e); }
      let id: string;
      try {
        id = String((await dms.send(new CreateReplicationSubnetGroupCommand(send as any))).ReplicationSubnetGroup?.ReplicationSubnetGroupIdentifier);
      } catch (e) {
        return reject(e, `create subnet group ${g.logicalId}`);
      }
      cleanup.push(() => dms.send(new DeleteReplicationSubnetGroupCommand({ ReplicationSubnetGroupIdentifier: id })));
      try {
        const got = (await dms.send(new DescribeReplicationSubnetGroupsCommand(filter('replication-subnet-group-id', id)))).ReplicationSubnetGroups?.[0];
        mismatches.push(...subnetGroupRoundTrip(send, got, `${g.logicalId}.`));
      } catch (e) {
        return fail('describe subnet group', e);
      }
    }
    for (const ep of input.endpoints) {
      let send: Record<string, unknown>;
      try { send = replaceTokens(fillNames(ep.input, 'EndpointIdentifier', ep.logicalId, hex), refs); } catch (e) { return fail('tokens', e); }
      let arn: string;
      try {
        arn = String((await dms.send(new CreateEndpointCommand(send as any))).Endpoint?.EndpointArn);
      } catch (e) {
        return reject(e, `create endpoint ${ep.logicalId}`);
      }
      cleanup.push(() => dms.send(new DeleteEndpointCommand({ EndpointArn: arn })));
      try {
        const got = (await dms.send(new DescribeEndpointsCommand(filter('endpoint-arn', arn)))).Endpoints?.[0];
        mismatches.push(...endpointRoundTrip(send, got, `${ep.logicalId}.`));
      } catch (e) {
        return fail('describe endpoint', e);
      }
    }
    for (const s of input.eventSubscriptions) {
      let send: Record<string, unknown>;
      try { send = replaceTokens(fillNames(s.input, 'SubscriptionName', s.logicalId, hex), refs); } catch (e) { return fail('tokens', e); }
      try {
        await dms.send(new CreateEventSubscriptionCommand(send as any));
      } catch (e) {
        return reject(e, `create event subscription ${s.logicalId}`);
      }
      const name = String(send.SubscriptionName);
      cleanup.push(() => dms.send(new DeleteEventSubscriptionCommand({ SubscriptionName: name })));
      try {
        const got = (await dms.send(new DescribeEventSubscriptionsCommand({ SubscriptionName: name }))).EventSubscriptionsList?.[0];
        if (got?.SnsTopicArn !== send.SnsTopicArn) mismatches.push(`${s.logicalId}.SnsTopicArn: returned ${JSON.stringify(got?.SnsTopicArn)}`);
      } catch (e) {
        return fail('describe event subscription', e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

const MAPPED = new Set([ENDPOINT, SUBNET_GROUP, CERTIFICATE, EVENT_SUB]);
const targetIds = (template: any): string[] => Object.keys(template?.Resources ?? {}).sort()
  .filter((id) => MAPPED.has(template.Resources[id]?.Type));

/** 変異の対象: pass と fail でプロパティが違う最初の DMS リソース、無ければ論理 ID 順で最初のもの。 */
export function targetOf(pass: any, fail?: any): string {
  const ids = targetIds(pass);
  if (!ids.length) throw new MapperError('no DMS resource');
  if (fail) {
    const diff = ids.find((id) => fail.Resources?.[id]?.Type === pass.Resources[id].Type
      && JSON.stringify(fail.Resources[id].Properties ?? {}) !== JSON.stringify(pass.Resources[id].Properties ?? {}));
    if (diff) return diff;
  }
  return ids[0];
}

const propsOf = (template: any, id: string): Record<string, any> => {
  const p = template.Resources?.[id]?.Properties;
  return isObj(p) ? p : {};
};

function withProps(template: any, id: string, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Path = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

function leaves(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 6 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 6) return [];
  const here: [Path, unknown][] = at.length ? [[at, v]] : [];
  if (intrinsic(v)) return here;
  if (Array.isArray(v)) return [...here, ...v.flatMap((x, i) => nodes(x, [...at, i], depth + 1))];
  if (isObj(v)) return [...here, ...Object.entries(v).flatMap(([k, x]) => nodes(x, [...at, k], depth + 1))];
  return here;
}

const getAt = (v: any, at: Path): any => at.reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), v);

function setAt(base: P, at: Path, value: unknown): P {
  const w = clone(base);
  let o: any = w;
  for (let i = 0; i < at.length - 1; i++) o = o[at[i]];
  o[at[at.length - 1]] = clone(value);
  return w;
}

function deleteAt(base: P, at: Path): P {
  const w = clone(base);
  const parent = getAt(w, at.slice(0, -1));
  const k = at[at.length - 1];
  if (Array.isArray(parent) && typeof k === 'number') parent.splice(k, 1);
  else if (isObj(parent)) delete parent[k as string];
  return w;
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    if (typeof v === 'number') for (const n of new Set([0, -1, 1, 65535, 65536, v + 1, v - 1])) if (n !== v) yield ['number', setAt(base, at, n)];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'string' && v !== '') yield ['empty-string', setAt(base, at, '')];
  }
}

function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

/** 列挙のような文字列項目の兄弟（大文字小文字、綴り違い、ほかの種類）。 */
export const ENUM_SAMPLES: Readonly<Record<string, readonly string[]>> = {
  EndpointType: ['source', 'target', 'SOURCE', 'Target', 'src', 'both'],
  EngineName: [
    'mysql', 'MySQL', 'postgres', 'postgresql', 'aurora', 'aurora-postgresql', 'mariadb', 'oracle', 'sqlserver', 'mssql', 'db2', 'db2-zos',
    'azuredb', 'sybase', 'mongodb', 'docdb', 's3', 'dynamodb', 'kinesis', 'kafka', 'opensearch', 'elasticsearch', 'redshift',
    'redshift-serverless', 'neptune', 'redis', 'babelfish', 'timestream', 'aurora-serverless', 'gcp-mysql', 'dms-transfer', 'bogus',
  ],
  SslMode: ['none', 'require', 'verify-ca', 'verify-full', 'REQUIRE', 'required', 'disable', 'prefer'],
};

function* gEnums(base: P): Gen {
  for (const [k, vs] of Object.entries(ENUM_SAMPLES)) {
    if (!(k in base) && k !== 'SslMode') continue;
    for (const v of vs) if (base[k] !== v) yield [`enum-${k}`, { ...clone(base), [k]: v }];
  }
}

const IDENTIFIERS = ['a', 'a'.repeat(255), 'a'.repeat(256), 'a--b', 'a-', '-a', '1a', 'a_b', 'a.b', 'a b', 'A-B', 'default', 'Default', 'a/b'];
const NAME_KEY: Readonly<Record<string, string>> = {
  [ENDPOINT]: 'EndpointIdentifier', [SUBNET_GROUP]: 'ReplicationSubnetGroupIdentifier', [CERTIFICATE]: 'CertificateIdentifier', [EVENT_SUB]: 'SubscriptionName',
};

function* gNames(base: P, type: string): Gen {
  const k = NAME_KEY[type];
  for (const n of IDENTIFIERS) yield ['name', { ...clone(base), [k]: n }];
}

/** 項目を足す（pass に無いものを、よくある値で）。 */
const ENDPOINT_ADDITIONS: Readonly<Record<string, unknown>> = {
  CertificateArn: 'arn:aws:dms:us-east-1:123456789012:cert:ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  KmsKeyId: 'arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012',
  ExtraConnectionAttributes: 'parallelLoadThreads=1',
  DatabaseName: 'app',
  Tags: [{ Key: 'k', Value: 'v' }],
};

function* gAdditions(base: P): Gen {
  for (const [k, v] of Object.entries(ENDPOINT_ADDITIONS)) if (!(k in base)) yield ['added', { ...clone(base), [k]: clone(v) }];
}

/** サブネットグループ: テンプレートのサブネットの AZ を揃える / 散らす（前提リソース側の変異）。 */
function* gSubnetAzs(template: any): Iterable<Mutant> {
  const subnets = Object.keys(template.Resources).sort().filter((id) => template.Resources[id]?.Type === SUBNET);
  if (subnets.length < 2) return;
  const az0 = template.Resources[subnets[0]].Properties?.AvailabilityZone;
  for (const id of subnets.slice(1)) {
    const t = clone(template);
    t.Resources[id].Properties.AvailabilityZone = clone(az0);
    yield ['subnet-az-same', t];
  }
  for (const [i, id] of subnets.entries()) {
    const t = clone(template);
    t.Resources[id].Properties.AvailabilityZone = AZS[(i + 2) % AZS.length];
    yield ['subnet-az-literal', t];
  }
}

// ---------------------------------------------------------------- family

export const KNOWN_GAPS: KnownGap[] = [];

export const dms: ApiFamily = {
  name: 'dms',
  resourceTypes: [ENDPOINT, SUBNET_GROUP, CERTIFICATE, EVENT_SUB, SUBNET, TOPIC],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-dms-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail): Iterable<Mutant> {
    void ruleId;
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const id = targetOf(pass, fail);
    const type = pass.Resources[id].Type;
    const base = clone(propsOf(pass, id));
    if (fail.Resources?.[id]?.Type === type) for (const [k, p] of gFromFail(base, propsOf(fail, id))) yield [k, withProps(pass, id, p)];
    for (const [k, p] of gOmission(base)) yield [k, withProps(pass, id, p)];
    for (const [k, p] of gValues(base)) yield [k, withProps(pass, id, p)];
    for (const [k, p] of gNames(base, type)) yield [k, withProps(pass, id, p)];
    if (type === ENDPOINT) {
      for (const [k, p] of gEnums(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gAdditions(base)) yield [k, withProps(pass, id, p)];
    }
    if (type === SUBNET_GROUP) {
      if (Array.isArray(base.SubnetIds) && base.SubnetIds.length) yield ['duplication', withProps(pass, id, { ...base, SubnetIds: [...base.SubnetIds, base.SubnetIds[0]] })];
      yield* gSubnetAzs(pass);
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of targetIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(Object.keys(template?.Resources ?? {}).sort()
    .filter((id) => MAPPED.has(template.Resources[id]?.Type) || template.Resources[id]?.Type === SUBNET)
    .map((id) => [id, propsOf(template, id)])),
};
