/**
 * emulator-sweep の AWS Transfer Family ファミリー（AWS::Transfer::*）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Transfer リソースを API で作る（参照される側が先、同じタイプは論理 ID 順）:
 *   Certificate -> ImportCertificate（ActiveDate / InactiveDate の文字列は日時に）、DescribeCertificate
 *   Profile     -> CreateProfile、DescribeProfile
 *   Workflow    -> CreateWorkflow、DescribeWorkflow
 *   Server      -> CreateServer（STARTING / OFFLINE のあいだ待つ。START_FAILED は拒否）、DescribeServer
 *   User        -> CreateUser（SshPublicKeys の 1 つ目を SshPublicKeyBody に、2 つ目以降は ImportSshPublicKey）、DescribeUser
 *   Connector   -> CreateConnector、DescribeConnector
 *   Agreement   -> CreateAgreement、DescribeAgreement
 * 受理されたら Describe で往復を確かめ（タグは順序を問わず、証明書の本文と秘密鍵は比べない）、逆順に消す。
 * 呼び出しの前に、エミュレータに残っている Transfer のリソースを全部消す（このファミリーはエミュレータを専有する前提）。
 *
 * プロパティの名前と形は CloudFormation と API で同じ（PascalCase）なので、SDK のモデル（client-transfer）の入力の形に沿って
 * 型だけ揃える（数値・真偽値の文字列 -> 値）。CloudFormation のレジストリスキーマ（aws-transfer-*.json）と 2026-12-17 に
 * 突き合わせた。違うのは User の SshPublicKeys（リスト）と API の SshPublicKeyBody（1 つ）だけ。API の入力に無い項目
 * （読み取り専用の Arn / ServerId / State / Status ほか、Server の CreateWithHostKey、Connector の EgressType）は MapperError
 * （黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。AWS::Transfer::WebApp（IAM Identity Center の
 * アプリケーションを作る。エミュレータは sso:CreateApplication を拒む）と HostKey は写さない。
 *
 * 前提リソース: エミュレータの Transfer は CloudWatch Logs のロググループ（StructuredLogDestinations）だけを引く（実測
 * 2026-12-17: ロール・Lambda・ワークフロー ID・シークレット・VPC・サブネットは存在を確かめない）。そこでテンプレートの
 * AWS::Logs::LogGroup だけをエミュレータに作り、IAM ロール・VPC・サブネット・セキュリティグループ・EIP・VPC エンドポイント・
 * Lambda 関数・バケット・シークレット・ベンチの ACM 証明書（{{resolve:ssm:/cdkpf/fixtures/acm/...}}）は形だけ正しい代役の値にする。
 * Ref / GetAtt: Server と User の Ref は Arn、Workflow / Profile / Certificate / Connector / Agreement は ID（レジストリスキーマの
 * primaryIdentifier）。GetAtt は ID と Arn。作るまで値の分からないものはトークンにして、呼び出しの直前に差し替える。
 * テンプレートの自アカウント（123456789012、sweep の preflight が注入する）はエミュレータの 000000000000 に読み替える。
 */
import { execFileSync } from 'child_process';
import { createHash } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CloudWatchLogsClient, CreateLogGroupCommand, DeleteLogGroupCommand } from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as tf from '@aws-sdk/client-transfer';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::Transfer::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const TEMPLATE_ACCOUNT = '123456789012';

export type Kind = 'certificate' | 'profile' | 'workflow' | 'server' | 'user' | 'connector' | 'agreement';
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Certificate`]: 'certificate',
  [`${NS}Profile`]: 'profile',
  [`${NS}Workflow`]: 'workflow',
  [`${NS}Server`]: 'server',
  [`${NS}User`]: 'user',
  [`${NS}Connector`]: 'connector',
  [`${NS}Agreement`]: 'agreement',
};
/** 作る順（参照される側が先）。 */
export const ORDER: readonly Kind[] = ['certificate', 'profile', 'workflow', 'server', 'user', 'connector', 'agreement'];
const TYPE_OF = (k: Kind) => Object.keys(KIND_OF).find((t) => KIND_OF[t] === k)!;

/** Ref で返る属性と、GetAtt で読める属性。 */
const REF_ATTR: Record<Kind, string> = {
  certificate: 'CertificateId', profile: 'ProfileId', workflow: 'WorkflowId', server: 'Arn', user: 'Arn', connector: 'ConnectorId', agreement: 'AgreementId',
};
const ATTRS: Record<Kind, readonly string[]> = {
  certificate: ['CertificateId', 'Arn'],
  profile: ['ProfileId', 'Arn'],
  workflow: ['WorkflowId', 'Arn'],
  server: ['ServerId', 'Arn'],
  user: ['Arn', 'ServerId', 'UserName'],
  connector: ['ConnectorId', 'Arn'],
  agreement: ['AgreementId', 'Arn'],
};
/** CreateX の入力の SDK スキーマ名。 */
const REQUEST: Record<Kind, string> = {
  certificate: 'ImportCertificateRequest', profile: 'CreateProfileRequest', workflow: 'CreateWorkflowRequest', server: 'CreateServerRequest',
  user: 'CreateUserRequest', connector: 'CreateConnectorRequest', agreement: 'CreateAgreementRequest',
};

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

const localize = (s: string): string => s.split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);

/** 論理 ID から決まる 17 桁の 16 進（代役の ID 用）。 */
const hex17 = (s: string): string => createHash('sha256').update(s).digest('hex').slice(0, 17);

// ---------------------------------------------------------------- intrinsics

export const TOKEN_RE = /\$\{cdkpf:transfer:([A-Za-z0-9]+)\.([A-Za-z]+)\}/g;
const token = (id: string, attr: string) => `\${cdkpf:transfer:${id}.${attr}}`;

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

type Resources = Record<string, any>;

export const ACM_STAND_IN = `arn:aws:acm:${REGION}:${EMULATOR_ACCOUNT}:certificate/12345678-1234-1234-1234-123456789012`;

/** ロググループ名（書かれていなければ論理 ID から作る。CloudFormation の生成名の代わり）。 */
export function logGroupName(id: string, res: Resources): string {
  const n = res[id]?.Properties?.LogGroupName;
  if (n === undefined) return `cdkpf-transfer-${id}`;
  if (typeof n !== 'string') throw new MapperError(`${id}.Properties.LogGroupName: not a literal string`);
  return n;
}

/** 代役（前提リソース）の Ref / GetAtt。エミュレータの Transfer は引かないので形だけ正しくする。 */
function standIn(id: string, attr: string | undefined, res: Resources, where: string): unknown {
  const t = String(res[id]?.Type);
  const h = hex17(id);
  const a = attr ?? 'Ref';
  const table: Record<string, Record<string, unknown>> = {
    'AWS::IAM::Role': { Ref: id, Arn: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/${id}`, RoleId: `AROA${h.toUpperCase()}` },
    'AWS::EC2::VPC': { Ref: `vpc-${h}`, VpcId: `vpc-${h}` },
    'AWS::EC2::Subnet': { Ref: `subnet-${h}`, SubnetId: `subnet-${h}` },
    'AWS::EC2::SecurityGroup': { Ref: `sg-${h}`, GroupId: `sg-${h}` },
    'AWS::EC2::EIP': { Ref: `198.51.100.${parseInt(h.slice(0, 2), 16) % 250 + 1}`, AllocationId: `eipalloc-${h}` },
    'AWS::EC2::VPCEndpoint': { Ref: `vpce-${h}`, Id: `vpce-${h}` },
    'AWS::Lambda::Function': { Ref: id.toLowerCase(), Arn: `arn:aws:lambda:${REGION}:${EMULATOR_ACCOUNT}:function:${id}` },
    'AWS::S3::Bucket': { Ref: `cdkpf-${id.toLowerCase()}`, Arn: `arn:aws:s3:::cdkpf-${id.toLowerCase()}` },
    'AWS::SecretsManager::Secret': { Ref: `arn:aws:secretsmanager:${REGION}:${EMULATOR_ACCOUNT}:secret:${id}-AbCdEf` },
    'AWS::ApiGateway::RestApi': { Ref: h.slice(0, 10), RootResourceId: h.slice(0, 10) },
    'AWS::Logs::LogGroup': {
      Ref: logGroupName(id, res), Arn: `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:${logGroupName(id, res)}:*`,
    },
  };
  const v = table[t]?.[a];
  if (v === undefined) throw new MapperError(`${where}: ${attr === undefined ? 'Ref' : `Fn::GetAtt ${id}.${attr}`} on ${t} is not mapped`);
  return v;
}

function refValue(id: string, res: Resources, where: string): unknown {
  if (PSEUDO[id] !== undefined) return PSEUDO[id];
  const r = res[id];
  if (!r) throw new MapperError(`${where}: Ref ${id} is not a resource of the template`);
  const k = KIND_OF[r.Type];
  return k ? token(id, REF_ATTR[k]) : standIn(id, undefined, res, where);
}

function attValue(id: string, attr: string, res: Resources, where: string): unknown {
  const r = res[id];
  if (!r) throw new MapperError(`${where}: Fn::GetAtt ${id} is not a resource of the template`);
  const k = KIND_OF[r.Type];
  if (k) {
    if (!ATTRS[k].includes(attr)) throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} is not mapped`);
    return token(id, attr);
  }
  return standIn(id, attr, res, where);
}

/** 値の中の組み込み関数を解決する（擬似パラメータ、代役、作るリソースのトークン）。 */
export function resolveValue(v: unknown, res: Resources, where: string): unknown {
  if (typeof v === 'string') {
    // ベンチの ACM 証明書（bench/fixtures.sh）は形だけ正しい ARN に（エミュレータの Transfer は証明書を引かない。実測 2026-12-17）
    if (/^\{\{resolve:ssm:\/cdkpf\/fixtures\/acm\/[\w-]+\}\}$/.test(v)) return ACM_STAND_IN;
    if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference is not mapped`);
    return localize(v);
  }
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, res, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const one = keys.length === 1 ? keys[0] : undefined;
  if (one === 'Ref') {
    if (typeof v.Ref !== 'string') throw new MapperError(`${where}: malformed Ref`);
    if (v.Ref === 'AWS::NoValue') throw new MapperError(`${where}: AWS::NoValue is not supported`);
    return refValue(v.Ref, res, where);
  }
  if (one === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    if (typeof id !== 'string' || typeof attr !== 'string') throw new MapperError(`${where}: malformed Fn::GetAtt`);
    return attValue(id, attr, res, where);
  }
  if (one === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return localize(v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      const [id, attr] = name.split('.');
      const x = attr === undefined ? refValue(id, res, where) : attValue(id, attr, res, where);
      if (typeof x !== 'string') throw new MapperError(`${where}: Fn::Sub variable \${${name}} is not a string`);
      return x;
    }));
  }
  if (one === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], res, `${where}.Fn::Join`);
    if (!Array.isArray(parts) || parts.some((p) => typeof p !== 'string')) throw new MapperError(`${where}: Fn::Join of a non-string list`);
    return parts.join(j[0]);
  }
  if (one === 'Fn::GetAZs') return ['us-east-1a', 'us-east-1b', 'us-east-1c'];
  if (one === 'Fn::Select') {
    const s = v['Fn::Select'];
    if (!Array.isArray(s) || s.length !== 2) throw new MapperError(`${where}: malformed Fn::Select`);
    const i = Number(resolveValue(s[0], res, where));
    const list = resolveValue(s[1], res, where);
    if (!Array.isArray(list) || !Number.isInteger(i) || i < 0 || i >= list.length) throw new MapperError(`${where}: Fn::Select out of range`);
    return list[i];
  }
  if (one !== undefined && (one.startsWith('Fn::') || one === 'Condition')) throw new MapperError(`${where}: intrinsic ${one} is not supported`);
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolveValue(x, res, `${where}.${k}`)]));
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  // [スキーマ, traits] の組（遅延参照）はスキーマを、単純スキーマ [0, ns, name, traits, type]（機密の文字列など）は型を
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)?.slice(0, 80)}`);
}

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s === 0) return str(v, where);
    if (s === 1) {
      if (typeof v === 'number') return v;
      if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
      throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
    }
    if (s === 2) {
      if (typeof v === 'boolean') return v;
      if (v === 'true' || v === 'false') return v === 'true';
      throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
    }
    if (s === 4) {
      // 日時: CloudFormation は文字列（ISO 8601）で書く
      if (typeof v !== 'string' || Number.isNaN(Date.parse(v))) throw new MapperError(`${where}: not a date: ${JSON.stringify(v)}`);
      return new Date(v);
    }
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const i = names.indexOf(k);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[k] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA = (n: string) => (tf as any)[`${n}$`];

export interface TransferCall {
  readonly id: string;
  readonly kind: Kind;
  readonly input: Record<string, any>;
  /** User: ImportSshPublicKey で足す 2 つ目以降の鍵。 */
  readonly extraKeys?: string[];
}

/** 前提リソースのうちエミュレータに作るもの（ロググループ）。 */
export interface LogGroupStep { readonly id: string; readonly name: string }

export interface TransferApiInput { readonly logGroups: LogGroupStep[]; readonly calls: TransferCall[] }

/** API の入力にない（CloudFormation だけにある）項目。 */
const CFN_ONLY: Record<Kind, readonly string[]> = {
  certificate: [], profile: [], workflow: [], server: [], user: ['SshPublicKeys'], connector: [], agreement: [],
};

const STAND_IN_TYPES = ['AWS::IAM::Role', 'AWS::EC2::VPC', 'AWS::EC2::Subnet', 'AWS::EC2::SecurityGroup', 'AWS::EC2::EIP', 'AWS::EC2::VPCEndpoint',
  'AWS::Lambda::Function', 'AWS::S3::Bucket', 'AWS::SecretsManager::Secret', 'AWS::ApiGateway::RestApi'];

export function mapResource(kind: Kind, id: string, p: Record<string, any>): TransferCall {
  const w = `${id}.Properties`;
  const rest: Record<string, any> = {};
  for (const [k, x] of Object.entries(p)) if (!CFN_ONLY[kind].includes(k)) rest[k] = x;
  const input = toShape(rest, SCHEMA(REQUEST[kind]), w) as Record<string, any>;
  if (kind === 'user' && p.SshPublicKeys !== undefined) {
    const keys = toShape(p.SshPublicKeys, 64, `${w}.SshPublicKeys`) as string[];
    if (keys.length) input.SshPublicKeyBody = keys[0];
    return { id, kind, input, extraKeys: keys.slice(1) };
  }
  return { id, kind, input };
}

export function toApiInput(template: any): TransferApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'], 'template');
  const res: Resources = template.Resources;
  const logGroups: LogGroupStep[] = [];
  const calls: TransferCall[] = [];
  for (const id of Object.keys(res).sort()) {
    const r = res[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const type = String(r.Type);
    const kind = KIND_OF[type];
    if (kind) {
      only(r, TOP_FIELDS, id);
      const raw = r.Properties === undefined ? {} : r.Properties;
      if (!isObj(raw)) throw new MapperError(`${id}.Properties: not an object`);
      calls.push(mapResource(kind, id, resolveValue(raw, res, `${id}.Properties`) as Record<string, any>));
    } else if (type === 'AWS::Logs::LogGroup') {
      const p = r.Properties ?? {};
      only(p, ['LogGroupName', 'RetentionInDays', 'Tags'], `${id}.Properties`);
      logGroups.push({ id, name: logGroupName(id, res) });
    } else if (!STAND_IN_TYPES.includes(type)) {
      throw new MapperError(`${id}: resource type ${type} is not mapped`);
    }
  }
  if (!calls.length) throw new MapperError('no AWS::Transfer resource in the template');
  calls.sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { logGroups, calls };
}

/** 比較・重複排除用（Date は ISO 文字列に）。 */
export const canonical = (x: unknown): unknown => canonicalJson(x);

// ---------------------------------------------------------------- emulator call

interface Clients { readonly tf: tf.TransferClient; readonly logs: CloudWatchLogsClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function cs(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { tf: new tf.TransferClient(clientConfig(conn)), logs: new CloudWatchLogsClient(clientConfig(conn)) };
    localOnly(c.tf, host);
    localOnly(c.logs, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function pages<T>(f: (token?: string) => Promise<{ items: T[]; next?: string }>): Promise<T[]> {
  const out: T[] = [];
  let next: string | undefined;
  do {
    const r = await f(next);
    out.push(...r.items);
    next = r.next;
  } while (next);
  return out;
}

/** エミュレータに残っている Transfer のリソースを全部消す（前の呼び出しが途中で落ちたときの残り）。 */
export async function wipe(c: Clients): Promise<void> {
  const ignore = () => undefined;
  const servers = await pages((t) => c.tf.send(new tf.ListServersCommand({ NextToken: t })).then((r) => ({ items: r.Servers ?? [], next: r.NextToken })));
  for (const s of servers) {
    const agreements = await pages((t) => c.tf.send(new tf.ListAgreementsCommand({ ServerId: s.ServerId, NextToken: t }))
      .then((r) => ({ items: r.Agreements ?? [], next: r.NextToken }))).catch(() => []);
    for (const a of agreements) await c.tf.send(new tf.DeleteAgreementCommand({ ServerId: s.ServerId, AgreementId: a.AgreementId })).catch(ignore);
    await c.tf.send(new tf.DeleteServerCommand({ ServerId: s.ServerId })).catch(ignore);
  }
  const connectors = await pages((t) => c.tf.send(new tf.ListConnectorsCommand({ NextToken: t })).then((r) => ({ items: r.Connectors ?? [], next: r.NextToken })));
  for (const x of connectors) await c.tf.send(new tf.DeleteConnectorCommand({ ConnectorId: x.ConnectorId })).catch(ignore);
  const profiles = await pages((t) => c.tf.send(new tf.ListProfilesCommand({ NextToken: t })).then((r) => ({ items: r.Profiles ?? [], next: r.NextToken })));
  for (const x of profiles) await c.tf.send(new tf.DeleteProfileCommand({ ProfileId: x.ProfileId })).catch(ignore);
  const certs = await pages((t) => c.tf.send(new tf.ListCertificatesCommand({ NextToken: t })).then((r) => ({ items: r.Certificates ?? [], next: r.NextToken })));
  for (const x of certs) await c.tf.send(new tf.DeleteCertificateCommand({ CertificateId: x.CertificateId })).catch(ignore);
  const workflows = await pages((t) => c.tf.send(new tf.ListWorkflowsCommand({ NextToken: t })).then((r) => ({ items: r.Workflows ?? [], next: r.NextToken })));
  for (const x of workflows) await c.tf.send(new tf.DeleteWorkflowCommand({ WorkflowId: x.WorkflowId })).catch(ignore);
}

/** トークンを作ったリソースの値に差し替える。 */
export function substitute(v: unknown, values: Map<string, string>): unknown {
  if (typeof v === 'string') {
    return v.replace(TOKEN_RE, (m, id: string, attr: string) => {
      const x = values.get(`${id}.${attr}`);
      if (x === undefined) throw new MapperError(`token ${m} has no value (is ${id} created after its user?)`);
      return x;
    });
  }
  if (v instanceof Date) return v;
  if (Array.isArray(v)) return v.map((x) => substitute(x, values));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, substitute(x, values)]));
  return v;
}

/** タグは順序を問わず Key -> Value で比べる。 */
function tagMismatches(sent: { Key: string; Value: string }[] | undefined, got: any[] | undefined, at: string): string[] {
  if (sent === undefined) return [];
  const m = (l: any[]) => JSON.stringify(l.map((t) => [t.Key, t.Value]).sort());
  return m(sent) === m(got ?? []) ? [] : [`${at}Tags: submitted ${m(sent)} != returned ${m(got ?? [])}`];
}

/** 往復比較から外す項目（Describe が返さない書き込み専用の値、別の形で返る値）。 */
const NOT_ECHOED: Record<Kind, readonly string[]> = {
  certificate: ['Certificate', 'CertificateChain', 'PrivateKey', 'Tags'],
  profile: ['Tags'],
  workflow: ['Tags'],
  server: ['HostKey', 'Tags'],
  user: ['SshPublicKeyBody', 'Tags'],
  connector: ['Tags'],
  agreement: ['Tags'],
};

async function create(c: Clients, x: TransferCall, input: Record<string, any>): Promise<{ values: Record<string, string>; cleanup: () => Promise<unknown> }> {
  switch (x.kind) {
    case 'certificate': {
      const id = (await c.tf.send(new tf.ImportCertificateCommand(input as any))).CertificateId!;
      const d = (await c.tf.send(new tf.DescribeCertificateCommand({ CertificateId: id }))).Certificate;
      return { values: { CertificateId: id, Arn: d?.Arn ?? '' }, cleanup: () => c.tf.send(new tf.DeleteCertificateCommand({ CertificateId: id })) };
    }
    case 'profile': {
      const id = (await c.tf.send(new tf.CreateProfileCommand(input as any))).ProfileId!;
      const d = (await c.tf.send(new tf.DescribeProfileCommand({ ProfileId: id }))).Profile;
      return { values: { ProfileId: id, Arn: d?.Arn ?? '' }, cleanup: () => c.tf.send(new tf.DeleteProfileCommand({ ProfileId: id })) };
    }
    case 'workflow': {
      const id = (await c.tf.send(new tf.CreateWorkflowCommand(input as any))).WorkflowId!;
      const d = (await c.tf.send(new tf.DescribeWorkflowCommand({ WorkflowId: id }))).Workflow;
      return { values: { WorkflowId: id, Arn: d?.Arn ?? '' }, cleanup: () => c.tf.send(new tf.DeleteWorkflowCommand({ WorkflowId: id })) };
    }
    case 'server': {
      const id = (await c.tf.send(new tf.CreateServerCommand(input as any))).ServerId!;
      const cleanup = () => c.tf.send(new tf.DeleteServerCommand({ ServerId: id }));
      let d = (await c.tf.send(new tf.DescribeServerCommand({ ServerId: id }))).Server;
      for (let i = 0; i < 60 && (d?.State === 'STARTING' || d?.State === 'OFFLINE'); i++) {
        await sleep(500);
        d = (await c.tf.send(new tf.DescribeServerCommand({ ServerId: id }))).Server;
      }
      if (d?.State === 'START_FAILED') {
        await cleanup().catch(() => undefined);
        throw Object.assign(new Error(`${x.id}: server state START_FAILED`), { $metadata: { httpStatusCode: 400 }, name: 'ServerStartFailed' });
      }
      return { values: { ServerId: id, Arn: d?.Arn ?? '' }, cleanup };
    }
    case 'user': {
      await c.tf.send(new tf.CreateUserCommand(input as any));
      for (const k of x.extraKeys ?? []) {
        await c.tf.send(new tf.ImportSshPublicKeyCommand({ ServerId: input.ServerId, UserName: input.UserName, SshPublicKeyBody: k }));
      }
      const d = (await c.tf.send(new tf.DescribeUserCommand({ ServerId: input.ServerId, UserName: input.UserName }))).User;
      return {
        values: { Arn: d?.Arn ?? '', ServerId: input.ServerId, UserName: input.UserName },
        cleanup: () => c.tf.send(new tf.DeleteUserCommand({ ServerId: input.ServerId, UserName: input.UserName })),
      };
    }
    case 'connector': {
      const id = (await c.tf.send(new tf.CreateConnectorCommand(input as any))).ConnectorId!;
      const d = (await c.tf.send(new tf.DescribeConnectorCommand({ ConnectorId: id }))).Connector;
      return { values: { ConnectorId: id, Arn: d?.Arn ?? '' }, cleanup: () => c.tf.send(new tf.DeleteConnectorCommand({ ConnectorId: id })) };
    }
    case 'agreement': {
      const id = (await c.tf.send(new tf.CreateAgreementCommand(input as any))).AgreementId!;
      const d = (await c.tf.send(new tf.DescribeAgreementCommand({ AgreementId: id, ServerId: input.ServerId }))).Agreement;
      return {
        values: { AgreementId: id, Arn: d?.Arn ?? '' },
        cleanup: () => c.tf.send(new tf.DeleteAgreementCommand({ AgreementId: id, ServerId: input.ServerId })),
      };
    }
    default:
      throw new Error(`unknown kind ${x.kind}`);
  }
}

async function describe(c: Clients, x: TransferCall, input: Record<string, any>, values: Record<string, string>): Promise<any> {
  switch (x.kind) {
    case 'certificate': return (await c.tf.send(new tf.DescribeCertificateCommand({ CertificateId: values.CertificateId }))).Certificate;
    case 'profile': return (await c.tf.send(new tf.DescribeProfileCommand({ ProfileId: values.ProfileId }))).Profile;
    case 'workflow': return (await c.tf.send(new tf.DescribeWorkflowCommand({ WorkflowId: values.WorkflowId }))).Workflow;
    case 'server': return (await c.tf.send(new tf.DescribeServerCommand({ ServerId: values.ServerId }))).Server;
    case 'user': return (await c.tf.send(new tf.DescribeUserCommand({ ServerId: input.ServerId, UserName: input.UserName }))).User;
    case 'connector': return (await c.tf.send(new tf.DescribeConnectorCommand({ ConnectorId: values.ConnectorId }))).Connector;
    case 'agreement': return (await c.tf.send(new tf.DescribeAgreementCommand({ AgreementId: values.AgreementId, ServerId: input.ServerId }))).Agreement;
    default: throw new Error(`unknown kind ${x.kind}`);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: TransferApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    if (!(e instanceof MapperError)) throw e;
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String(e.message) };
  }
  const c = cs(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  try {
    try { await wipe(c); } catch (e) { return fail('wipe', e); }
    for (const g of api.logGroups) {
      try {
        await c.logs.send(new CreateLogGroupCommand({ logGroupName: g.name }));
      } catch (e) {
        if (serviceError(e)?.code !== 'ResourceAlreadyExistsException') return fail(`create:${g.id}`, e);
      }
      cleanup.push(() => c.logs.send(new DeleteLogGroupCommand({ logGroupName: g.name })));
    }
    const values = new Map<string, string>();
    for (const x of api.calls) {
      let input: Record<string, any>;
      try { input = substitute(x.input, values) as Record<string, any>; } catch (e) { return fail(`substitute:${x.id}`, e); }
      let made: { values: Record<string, string>; cleanup: () => Promise<unknown> };
      try {
        made = await create(c, x, input);
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`create:${x.id}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${x.id}: ${se.message}` };
      }
      cleanup.push(made.cleanup);
      for (const [k, v] of Object.entries(made.values)) values.set(`${x.id}.${k}`, v);
      try {
        const got = await describe(c, x, input, made.values);
        const sent: Record<string, any> = {};
        for (const [k, v] of Object.entries(input)) if (!NOT_ECHOED[x.kind].includes(k)) sent[k] = v;
        mismatches.push(...subsetMismatches(canonicalJson(sent), canonicalJson(got), `${x.id}.`));
        mismatches.push(...tagMismatches(input.Tags, got?.Tags, `${x.id}.`));
        if (x.kind === 'user' && input.SshPublicKeyBody !== undefined) {
          const n = (got?.SshPublicKeys ?? []).length;
          const want = 1 + (x.extraKeys?.length ?? 0);
          if (n !== want) mismatches.push(`${x.id}.SshPublicKeys: submitted ${want} keys != returned ${n}`);
        }
      } catch (e) {
        return fail(`get:${x.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

const propsAt = (t: any, id: string): Record<string, any> => t.Resources[id].Properties ?? {};

function withProps(t: any, id: string, props: Record<string, any>): any {
  const n = clone(t);
  n.Resources[id].Properties = clone(props);
  return n;
}

/** Properties の中の葉と中間ノードのパス（削除の候補）。 */
function* nodes(v: unknown, at: string[] = []): Iterable<string[]> {
  if (!isObj(v)) return;
  for (const [k, x] of Object.entries(v)) {
    yield [...at, k];
    yield* nodes(x, [...at, k]);
  }
}

function deleteAt(props: Record<string, any>, at: string[]): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) o = o[k];
  delete o[at[at.length - 1]];
  return n;
}

function setAt(props: Record<string, any>, at: string[], value: unknown): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) { if (!isObj(o[k])) o[k] = {}; o = o[k]; }
  o[at[at.length - 1]] = clone(value);
  return n;
}

// ---------------------------------------------------------------- fixtures for mutants

let pemCache: { cert: string; key: string; cert2: string } | undefined;
/** 自己署名証明書（openssl で作る。変異体の生成中に 1 度だけ）。 */
export function pems(): { cert: string; key: string; cert2: string } {
  if (pemCache) return pemCache;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cdkpf-transfer-cert-'));
  try {
    const mk = (n: string) => execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(dir, `${n}k.pem`),
      '-out', path.join(dir, `${n}c.pem`), '-days', '365', '-subj', `/CN=cdkpf-${n}.example.com`], { stdio: 'ignore' });
    mk('a');
    mk('b');
    const r = (f: string) => fs.readFileSync(path.join(dir, f), 'utf8');
    pemCache = { cert: r('ac.pem'), key: r('ak.pem'), cert2: r('bc.pem') };
    return pemCache;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const ROLE = `arn:aws:iam::${TEMPLATE_ACCOUNT}:role/cdkpf-transfer`;
const a = (n: number, ch = 'a') => ch.repeat(n);
/** 実在する形の ssh 公開鍵（ed25519、中身は固定のダミー）。 */
const SSH_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGbV0Hk5O1m9k0b3c0aGJ3Y2xvdWRwcmVmbGlnaHR0ZXN0a2V5 cdkpf';
const SSH_KEY2 = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHN0cmFuc2Zlcm11dGFudHRlc3RrZXl0d29jZGtwZnRlc3Qx cdkpf2';
const SSH_RSA = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 cdkpf';

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const DELETE_STEP = { Type: 'DELETE', DeleteStepDetails: { Name: 'del', SourceFileLocation: '${original.file}' } };
const COPY_STEP = { Type: 'COPY', CopyStepDetails: { Name: 'copy', DestinationFileLocation: { S3FileLocation: { Bucket: 'cdkpf-dest', Key: 'in/' } }, OverwriteExisting: 'FALSE', SourceFileLocation: '${original.file}' } };
const CUSTOM_STEP = { Type: 'CUSTOM', CustomStepDetails: { Name: 'custom', Target: `arn:aws:lambda:us-east-1:${TEMPLATE_ACCOUNT}:function:cdkpf`, TimeoutSeconds: 60, SourceFileLocation: '${original.file}' } };
const TAG_STEP = { Type: 'TAG', TagStepDetails: { Name: 'tag', Tags: [{ Key: 'k', Value: 'v' }], SourceFileLocation: '${original.file}' } };
const DECRYPT_STEP = { Type: 'DECRYPT', DecryptStepDetails: { Name: 'decrypt', Type: 'PGP', DestinationFileLocation: { S3FileLocation: { Bucket: 'cdkpf-dest', Key: 'out/' } }, OverwriteExisting: 'FALSE', SourceFileLocation: '${original.file}' } };

/** ほかの種類の最小のリソース（パック全体のルールにその種類の入力を見せる）。serverId は同じテンプレートのサーバー。 */
function minimal(kind: Kind, serverId: string | undefined): Record<string, any> {
  const p = pems();
  const sid = serverId ? { 'Fn::GetAtt': [serverId, 'ServerId'] } : undefined;
  switch (kind) {
    case 'workflow': return { CWorkflow: { Type: TYPE_OF('workflow'), Properties: { Steps: [DELETE_STEP] } } };
    case 'profile': return { CProfile: { Type: TYPE_OF('profile'), Properties: { As2Id: 'cdkpf-local', ProfileType: 'LOCAL' } } };
    case 'certificate': return { CCert: { Type: TYPE_OF('certificate'), Properties: { Usage: 'SIGNING', Certificate: p.cert } } };
    case 'user':
      return sid ? { CUser: { Type: TYPE_OF('user'), Properties: { ServerId: sid, UserName: 'cdkpf-user', Role: ROLE } } } : {};
    case 'connector':
      return {
        CConnector: {
          Type: TYPE_OF('connector'),
          Properties: { Url: 'sftp://cdkpf.example.com', AccessRole: ROLE, SftpConfig: { UserSecretId: `arn:aws:secretsmanager:us-east-1:${TEMPLATE_ACCOUNT}:secret:cdkpf-AbCdEf`, TrustedHostKeys: [SSH_KEY] } },
        },
      };
    case 'agreement':
      return {
        CAs2Server: {
          Type: TYPE_OF('server'),
          // AWS は As2Transports の無い AS2 サーバーを拒む（エミュレータは受理する。実測 2026-12-17）
          Properties: { Protocols: ['AS2'], EndpointType: 'VPC', EndpointDetails: { VpcId: 'vpc-0123456789abcdef0', SubnetIds: ['subnet-0123456789abcdef0'] }, ProtocolDetails: { As2Transports: ['HTTP'] } },
        },
        CLocal: { Type: TYPE_OF('profile'), Properties: { As2Id: 'cdkpf-local', ProfileType: 'LOCAL' } },
        CPartner: { Type: TYPE_OF('profile'), Properties: { As2Id: 'cdkpf-partner', ProfileType: 'PARTNER' } },
        CAgreement: {
          Type: TYPE_OF('agreement'),
          Properties: { ServerId: { 'Fn::GetAtt': ['CAs2Server', 'ServerId'] }, LocalProfileId: { Ref: 'CLocal' }, PartnerProfileId: { Ref: 'CPartner' }, AccessRole: ROLE, BaseDirectory: '/cdkpf-bucket/in' },
        },
      };
    default: return {};
  }
}

export const TAG_VALUES: unknown[] = [[], [{ Key: 'k', Value: 'v' }], [{ Key: '', Value: 'v' }], [{ Key: 'aws:x', Value: 'v' }], [{ Key: a(128), Value: 'v' }], [{ Key: a(129), Value: 'v' }],
  [{ Key: 'k', Value: a(256) }], [{ Key: 'k', Value: a(257) }], [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }],
  Array.from({ length: 50 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })), Array.from({ length: 51 }, (_, i) => ({ Key: `k${i}`, Value: 'v' }))];

const VPC_DETAILS = { VpcId: 'vpc-0123456789abcdef0', SubnetIds: ['subnet-0123456789abcdef0'] };
const IDP: Record<string, Props> = {
  SERVICE_MANAGED: {},
  API_GATEWAY: { IdentityProviderDetails: { Url: 'https://abcdefghij.execute-api.us-east-1.amazonaws.com/prod', InvocationRole: ROLE } },
  AWS_DIRECTORY_SERVICE: { IdentityProviderDetails: { DirectoryId: 'd-0123456789' } },
  AWS_LAMBDA: { IdentityProviderDetails: { Function: `arn:aws:lambda:us-east-1:${TEMPLATE_ACCOUNT}:function:cdkpf-idp` } },
};
const ENDPOINTS: Record<string, Props> = {
  PUBLIC: { EndpointType: 'PUBLIC' },
  VPC: { EndpointType: 'VPC', EndpointDetails: VPC_DETAILS },
  VPC_ENDPOINT: { EndpointType: 'VPC_ENDPOINT', EndpointDetails: { VpcEndpointId: 'vpce-0123456789abcdef0' } },
};
const PROTOCOL_SETS: string[][] = [['SFTP'], ['FTP'], ['FTPS'], ['AS2'], ['SFTP', 'FTP'], ['SFTP', 'FTPS'], ['SFTP', 'AS2'], ['FTP', 'FTPS'], ['FTPS', 'AS2'],
  ['SFTP', 'FTPS', 'FTP'], ['SFTP', 'FTPS', 'FTP', 'AS2']];

/** サーバーの組み合わせ（プロトコル x エンドポイント x ID プロバイダー x 証明書）。制約の多くはこの組み合わせにある。 */
function* gServerMatrix(base: Props): Gen {
  const cert = 'arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012';
  const keep = Object.fromEntries(Object.entries(base).filter(([k]) => !['Protocols', 'EndpointType', 'EndpointDetails', 'IdentityProviderType', 'IdentityProviderDetails', 'Certificate', 'ProtocolDetails'].includes(k)));
  for (const protos of PROTOCOL_SETS) {
    for (const [ep, epv] of Object.entries(ENDPOINTS)) {
      for (const [idp, idpv] of Object.entries(IDP)) {
        for (const withCert of [false, true]) {
          yield ['server-matrix', { ...clone(keep), Protocols: protos, ...clone(epv), IdentityProviderType: idp, ...clone(idpv), ...(withCert ? { Certificate: cert } : {}) }];
        }
      }
    }
  }
}

export const SERVER_VALUES: Record<string, unknown[]> = {
  Protocols: [[], ['sftp'], ['SFTP', 'SFTP'], ['SFTP', 'FTPS', 'FTP', 'AS2', 'SFTP'], ['BOGUS']],
  EndpointType: ['PUBLIC', 'VPC', 'VPC_ENDPOINT', 'public', 'BOGUS'],
  Domain: ['S3', 'EFS', 's3', 'BOGUS'],
  IdentityProviderType: ['SERVICE_MANAGED', 'API_GATEWAY', 'AWS_DIRECTORY_SERVICE', 'AWS_LAMBDA', 'BOGUS'],
  IdentityProviderDetails: [{}, IDP.API_GATEWAY.IdentityProviderDetails, IDP.AWS_DIRECTORY_SERVICE.IdentityProviderDetails, IDP.AWS_LAMBDA.IdentityProviderDetails,
    { Url: 'https://abcdefghij.execute-api.us-east-1.amazonaws.com/prod' }, { InvocationRole: ROLE }, { Function: 'arn:aws:lambda:us-east-1:123456789012:function:f', DirectoryId: 'd-0123456789' },
    { Function: 'arn:aws:lambda:us-east-1:123456789012:function:f', SftpAuthenticationMethods: 'PASSWORD' }, { SftpAuthenticationMethods: 'PUBLIC_KEY_OR_PASSWORD' },
    { DirectoryId: 'd-012345678' }, { Function: 'not-an-arn' }, { Url: 'http://example.com', InvocationRole: ROLE }],
  Certificate: ['', 'arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012', 'arn:aws:acm:us-west-2:123456789012:certificate/12345678-1234-1234-1234-123456789012', 'not-an-arn'],
  LoggingRole: ['', ROLE, 'not-an-arn', 'arn:aws:iam::123456789012:user/u'],
  PreAuthenticationLoginBanner: ['', 'hello', a(4096), a(4097), 'こんにちは', 'line1\nline2'],
  PostAuthenticationLoginBanner: ['', 'hello', a(4096), a(4097), 'こんにちは'],
  SecurityPolicyName: ['TransferSecurityPolicy-2024-01', 'TransferSecurityPolicy-2018-11', 'TransferSecurityPolicy-2020-06', 'TransferSecurityPolicy-2022-03',
    'TransferSecurityPolicy-2023-05', 'TransferSecurityPolicy-2025-03', 'TransferSecurityPolicy-FIPS-2020-06', 'TransferSecurityPolicy-FIPS-2023-05', 'TransferSecurityPolicy-FIPS-2024-01',
    'TransferSecurityPolicy-FIPS-2024-05', 'TransferSecurityPolicy-FIPS-2025-03', 'TransferSecurityPolicy-PQ-SSH-Experimental-2023-04', 'TransferSecurityPolicy-PQ-SSH-FIPS-Experimental-2023-04',
    'TransferSecurityPolicy-Restricted-2018-11', 'TransferSecurityPolicy-Restricted-2020-06', 'TransferSecurityPolicy-Restricted-2024-06', 'TransferSecurityPolicy-AS2Restricted-2025-07',
    'TransferSecurityPolicy-SshAuditCompliant-2025-02', 'TransferSecurityPolicy-Bogus-2024-01', 'TransferSFTPConnectorSecurityPolicy-2024-03', ''],
  IpAddressType: ['IPV4', 'DUALSTACK', 'BOGUS'],
  StructuredLogDestinations: [[], ['arn:aws:logs:us-east-1:123456789012:log-group:cdkpf-transfer-nope:*'], ['not-an-arn']],
  S3StorageOptions: [{}, { DirectoryListingOptimization: 'ENABLED' }, { DirectoryListingOptimization: 'DISABLED' }, { DirectoryListingOptimization: 'BOGUS' }],
  WorkflowDetails: [{}, { OnUpload: [] }, { OnPartialUpload: [] }, { OnUpload: [{ WorkflowId: 'w-0123456789abcdef0', ExecutionRole: ROLE }] },
    { OnPartialUpload: [{ WorkflowId: 'w-0123456789abcdef0', ExecutionRole: ROLE }] },
    { OnUpload: [{ WorkflowId: 'w-0123456789abcdef0', ExecutionRole: ROLE }, { WorkflowId: 'w-0123456789abcdef1', ExecutionRole: ROLE }] },
    { OnUpload: [{ WorkflowId: 'w-0123456789abcdef0' }] }, { OnUpload: [{ ExecutionRole: ROLE }] }],
};

export const PROTOCOL_DETAILS: unknown[] = [{}, { PassiveIp: 'AUTO' }, { PassiveIp: '0.0.0.0' }, { PassiveIp: '198.51.100.1' }, { PassiveIp: '' }, { PassiveIp: 'BOGUS' },
  { PassiveIp: '256.1.1.1' }, { PassiveIp: 'auto' },
  { TlsSessionResumptionMode: 'DISABLED' }, { TlsSessionResumptionMode: 'ENABLED' }, { TlsSessionResumptionMode: 'ENFORCED' }, { TlsSessionResumptionMode: 'BOGUS' },
  { SetStatOption: 'DEFAULT' }, { SetStatOption: 'ENABLE_NO_OP' }, { SetStatOption: 'BOGUS' },
  { As2Transports: ['HTTP'] }, { As2Transports: [] }, { As2Transports: ['HTTPS'] }, { As2Transports: ['HTTP', 'HTTP'] },
  { ProxyConfig: { SftpMode: 'NONE' } }, { ProxyConfig: { SftpMode: 'PROXY_PROTOCOL_V2_ENFORCED' } }, { ProxyConfig: { SftpMode: 'BOGUS' } }, { ProxyConfig: {} },
  ...[22, 21, 0, 1, 1023, 1024, 1999, 2000, 2222, 8022, 65535, 65536].map((p) => ({ SftpPorts: [{ SftpPort: p }] })),
  { SftpPorts: [] }, { SftpPorts: [{ SftpPort: 22 }, { SftpPort: 2222 }] }, { SftpPorts: [{ SftpPort: 2222 }, { SftpPort: 2222 }] },
  { SftpPorts: [{ SftpPort: 22 }, { SftpPort: 2222 }, { SftpPort: 3333 }] }, { SftpPorts: [{ SftpPort: 22 }, { SftpPort: 2222 }, { SftpPort: 3333 }, { SftpPort: 4444 }] },
  { SftpPorts: [{ SftpPort: 22, CommunicationMode: 'CLIENT_TALK_FIRST' }] }, { SftpPorts: [{ SftpPort: 2222, CommunicationMode: 'CLIENT_TALK_FIRST' }] },
  { SftpPorts: [{ SftpPort: 2222, CommunicationMode: 'SERVER_TALK_FIRST' }] }, { SftpPorts: [{ SftpPort: 2222, CommunicationMode: 'BOGUS' }] },
  { SftpPorts: [{ SftpPort: 2222 }], ProxyConfig: { SftpMode: 'PROXY_PROTOCOL_V2_ENFORCED' } },
  { SftpPorts: [{ SftpPort: 2222 }], PassiveIp: '198.51.100.1' },
];

const ENDPOINT_DETAILS: unknown[] = [{}, VPC_DETAILS, { VpcId: 'vpc-0123456789abcdef0' }, { SubnetIds: ['subnet-0123456789abcdef0'] },
  { ...VPC_DETAILS, AddressAllocationIds: ['eipalloc-0123456789abcdef0'] }, { ...VPC_DETAILS, AddressAllocationIds: ['eipalloc-0123456789abcdef0', 'eipalloc-0123456789abcdef1'] },
  { ...VPC_DETAILS, SecurityGroupIds: ['sg-0123456789abcdef0'] }, { ...VPC_DETAILS, SecurityGroupIds: Array.from({ length: 6 }, (_, i) => `sg-0123456789abcdef${i}`) },
  { VpcEndpointId: 'vpce-0123456789abcdef0' }, { ...VPC_DETAILS, VpcEndpointId: 'vpce-0123456789abcdef0' },
  { VpcId: 'vpc-0123456789abcdef0', SubnetIds: ['subnet-0123456789abcdef0', 'subnet-0123456789abcdef1', 'subnet-0123456789abcdef2', 'subnet-0123456789abcdef3'] },
  { VpcId: 'vpc-0123456789abcdef0', SubnetIds: [] }];

function* gServer(base: Props): Gen {
  for (const [k, vs] of Object.entries(SERVER_VALUES)) for (const v of vs) yield [k in base ? `value-${k}` : `added-${k}`, { ...clone(base), [k]: clone(v) }];
  for (const v of PROTOCOL_DETAILS) yield ['protocol-details', { ...clone(base), ProtocolDetails: clone(v) }];
  for (const v of ENDPOINT_DETAILS) {
    for (const ep of ['VPC', 'VPC_ENDPOINT', 'PUBLIC']) yield ['endpoint-details', { ...clone(base), EndpointType: ep, EndpointDetails: clone(v) }];
  }
  // EFS ドメインと S3 のディレクトリ一覧最適化、構造化ログとロギングロール
  yield ['domain-combo', { ...clone(base), Domain: 'EFS', S3StorageOptions: { DirectoryListingOptimization: 'ENABLED' } }];
  yield ['domain-combo', { ...clone(base), Domain: 'EFS', S3StorageOptions: { DirectoryListingOptimization: 'DISABLED' } }];
  yield ['dualstack', { ...clone(base), IpAddressType: 'DUALSTACK', ...ENDPOINTS.VPC }];
  yield ['dualstack', { ...clone(base), IpAddressType: 'DUALSTACK', ...ENDPOINTS.VPC_ENDPOINT }];
  // AS2 / FTPS の付随設定
  yield ['as2-transports', { ...clone(base), Protocols: ['AS2'], ...ENDPOINTS.VPC, ProtocolDetails: { As2Transports: ['HTTP'] } }];
  yield ['as2-transports', { ...clone(base), Protocols: ['SFTP'], ProtocolDetails: { As2Transports: ['HTTP'] } }];
  yield ['passive-ip', { ...clone(base), Protocols: ['FTPS'], ...ENDPOINTS.VPC, ...IDP.AWS_LAMBDA, IdentityProviderType: 'AWS_LAMBDA', Certificate: 'arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012', ProtocolDetails: { PassiveIp: '198.51.100.1' } }];
  yield ['tls-resumption', { ...clone(base), Protocols: ['SFTP'], ProtocolDetails: { TlsSessionResumptionMode: 'ENFORCED' } }];
  yield* gServerMatrix(base);
  for (const t of TAG_VALUES) yield ['tags', { ...clone(base), Tags: clone(t) }];
}

/** 構造化ログ先とワークフローをテンプレートの中のリソースで渡す。 */
function* gServerRefs(t: any, id: string): Iterable<Mutant> {
  const n = clone(t);
  n.Resources.CLogs = { Type: 'AWS::Logs::LogGroup', Properties: { LogGroupName: 'cdkpf-transfer-logs' } };
  for (const v of [[{ 'Fn::GetAtt': ['CLogs', 'Arn'] }], [{ 'Fn::Sub': 'arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:cdkpf-transfer-logs' }],
    [{ 'Fn::GetAtt': ['CLogs', 'Arn'] }, { 'Fn::GetAtt': ['CLogs', 'Arn'] }]]) {
    yield ['structured-logs', withProps(n, id, { ...propsAt(n, id), StructuredLogDestinations: v })];
    yield ['structured-logs-role', withProps(n, id, { ...propsAt(n, id), StructuredLogDestinations: v, LoggingRole: ROLE })];
  }
  const w = clone(t);
  w.Resources.CWorkflow = { Type: TYPE_OF('workflow'), Properties: { Steps: [DELETE_STEP] } };
  const wd = (k: string) => ({ [k]: [{ WorkflowId: { 'Fn::GetAtt': ['CWorkflow', 'WorkflowId'] }, ExecutionRole: ROLE }] });
  yield ['workflow-details', withProps(w, id, { ...propsAt(w, id), WorkflowDetails: wd('OnUpload') })];
  yield ['workflow-details', withProps(w, id, { ...propsAt(w, id), WorkflowDetails: wd('OnPartialUpload') })];
  yield ['workflow-details', withProps(w, id, { ...propsAt(w, id), WorkflowDetails: { ...wd('OnUpload'), ...wd('OnPartialUpload') } })];
  yield ['workflow-details', withProps(w, id, { ...propsAt(w, id), WorkflowDetails: { OnPartialUpload: [{ WorkflowId: { Ref: 'CWorkflow' } }] } })];
}

const USER_VALUES: Record<string, unknown[]> = {
  UserName: ['ab', 'abc', a(100), a(101), 'a b', '-abc', 'a@b.c', 'a.b-c_d', 'ユーザー', 'ABC'],
  HomeDirectory: ['', '/', '/cdkpf-bucket', '/cdkpf-bucket/home', 'cdkpf-bucket', `/${a(1023)}`, `/${a(1024)}`, '/a//b', '/a/../b'],
  HomeDirectoryType: ['PATH', 'LOGICAL', 'BOGUS'],
  HomeDirectoryMappings: [[], [{ Entry: '/', Target: '/cdkpf-bucket/home' }], [{ Entry: '/', Target: '/cdkpf-bucket/home', Type: 'DIRECTORY' }],
    [{ Entry: '/', Target: '/cdkpf-bucket/home', Type: 'FILE' }], [{ Entry: 'x', Target: '/cdkpf-bucket' }], [{ Entry: '/', Target: 'cdkpf-bucket' }],
    [{ Entry: '/a', Target: '/b' }, { Entry: '/a', Target: '/c' }], [{ Entry: '/', Target: '/cdkpf-bucket/${transfer:UserName}' }],
    Array.from({ length: 51 }, (_, i) => ({ Entry: `/e${i}`, Target: `/cdkpf-bucket/t${i}` }))],
  Policy: ['', '{}', 'not-json', JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 's3:ListBucket', Resource: 'arn:aws:s3:::cdkpf-bucket' }] }),
    JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 's3:*', Resource: `arn:aws:s3:::${a(2000)}` }] })],
  PosixProfile: [{ Uid: 0, Gid: 0 }, { Uid: 1000, Gid: 1000 }, { Uid: 4294967295, Gid: 4294967295 }, { Uid: 4294967296, Gid: 0 }, { Uid: -1, Gid: 0 },
    { Uid: 1000, Gid: 1000, SecondaryGids: [] }, { Uid: 1000, Gid: 1000, SecondaryGids: Array.from({ length: 16 }, (_, i) => i) },
    { Uid: 1000, Gid: 1000, SecondaryGids: Array.from({ length: 17 }, (_, i) => i) }, { Uid: 1000 }, { Gid: 1000 }],
  SshPublicKeys: [[], [SSH_KEY], [SSH_RSA], [SSH_KEY, SSH_KEY2], [SSH_KEY, SSH_KEY], ['not-a-key'], [''], ['ssh-dss AAAAB3NzaC1kc3MAAACBAP cdkpf'],
    Array.from({ length: 51 }, () => SSH_KEY)],
  Role: [ROLE, 'not-an-arn', 'arn:aws:iam::123456789012:user/u', 'arn:aws:iam::210987654321:role/other'],
};

function* gUser(base: Props): Gen {
  for (const [k, vs] of Object.entries(USER_VALUES)) for (const v of vs) yield [k in base ? `value-${k}` : `added-${k}`, { ...clone(base), [k]: clone(v) }];
  // ホームディレクトリの種類と対応表・パスの組み合わせ
  for (const type of ['PATH', 'LOGICAL', undefined]) {
    for (const hd of [undefined, '/cdkpf-bucket/home']) {
      for (const m of [undefined, [{ Entry: '/', Target: '/cdkpf-bucket/home' }]]) {
        const n = clone(base);
        delete n.HomeDirectoryType; delete n.HomeDirectory; delete n.HomeDirectoryMappings;
        if (type) n.HomeDirectoryType = type;
        if (hd) n.HomeDirectory = hd;
        if (m) n.HomeDirectoryMappings = clone(m);
        yield ['home-combo', n];
      }
    }
  }
  for (const t of TAG_VALUES) yield ['tags', { ...clone(base), Tags: clone(t) }];
}

const STEP_LIST: unknown[] = [DELETE_STEP, COPY_STEP, CUSTOM_STEP, TAG_STEP, DECRYPT_STEP];
const step = (s: any, patch: (d: any) => void) => { const n = clone(s); patch(n); return n; };
const detailsKey = (s: any) => Object.keys(s).find((k) => k.endsWith('StepDetails'))!;
export const STEPS_VALUES: unknown[] = [
  [], ...STEP_LIST.map((s) => [s]), STEP_LIST, Array.from({ length: 8 }, () => DELETE_STEP), Array.from({ length: 9 }, () => DELETE_STEP),
  [step(COPY_STEP, (s) => { delete s.CopyStepDetails.DestinationFileLocation; })],
  [step(COPY_STEP, (s) => { s.CopyStepDetails.DestinationFileLocation = { S3FileLocation: { Bucket: 'cdkpf-dest' } }; })],
  [step(COPY_STEP, (s) => { s.CopyStepDetails.DestinationFileLocation = { S3FileLocation: { Key: 'k' } }; })],
  [step(COPY_STEP, (s) => { s.CopyStepDetails.OverwriteExisting = 'BOGUS'; })],
  [step(COPY_STEP, (s) => { s.CopyStepDetails.SourceFileLocation = '${previous.file}'; })],
  [step(COPY_STEP, (s) => { s.CopyStepDetails.SourceFileLocation = 'original.file'; })],
  [step(CUSTOM_STEP, (s) => { delete s.CustomStepDetails.Target; })],
  ...[0, 1, 1800, 1801].map((t) => [step(CUSTOM_STEP, (s) => { s.CustomStepDetails.TimeoutSeconds = t; })]),
  [step(CUSTOM_STEP, (s) => { delete s.CustomStepDetails.TimeoutSeconds; })],
  [step(CUSTOM_STEP, (s) => { s.CustomStepDetails.Target = 'not-an-arn'; })],
  [step(TAG_STEP, (s) => { s.TagStepDetails.Tags = []; })],
  [step(TAG_STEP, (s) => { delete s.TagStepDetails.Tags; })],
  [step(TAG_STEP, (s) => { s.TagStepDetails.Tags = Array.from({ length: 10 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })); })],
  [step(TAG_STEP, (s) => { s.TagStepDetails.Tags = Array.from({ length: 11 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })); })],
  [step(TAG_STEP, (s) => { s.TagStepDetails.Tags = [{ Key: '', Value: 'v' }]; })],
  [step(DECRYPT_STEP, (s) => { delete s.DecryptStepDetails.DestinationFileLocation; })],
  [step(DECRYPT_STEP, (s) => { s.DecryptStepDetails.DestinationFileLocation = { EfsFileLocation: { FileSystemId: 'fs-0123456789abcdef0', Path: '/out' } }; })],
  [step(DECRYPT_STEP, (s) => { s.DecryptStepDetails.DestinationFileLocation = { S3FileLocation: { Bucket: 'cdkpf-dest', Key: 'k' }, EfsFileLocation: { FileSystemId: 'fs-0123456789abcdef0', Path: '/out' } }; })],
  [step(DECRYPT_STEP, (s) => { delete s.DecryptStepDetails.Type; })],
  [step(DECRYPT_STEP, (s) => { s.DecryptStepDetails.Type = 'BOGUS'; })],
  ...STEP_LIST.map((s: any) => [step(s, (n) => { n[detailsKey(n)].Name = a(30); })]),
  ...STEP_LIST.map((s: any) => [step(s, (n) => { n[detailsKey(n)].Name = a(31); })]),
  ...STEP_LIST.map((s: any) => [step(s, (n) => { n[detailsKey(n)].Name = 'a b'; })]),
  ...STEP_LIST.map((s: any) => [step(s, (n) => { delete n[detailsKey(n)].Name; })]),
  ...STEP_LIST.map((s: any) => [step(s, (n) => { delete n.Type; })]),
  ...STEP_LIST.map((s: any) => [step(s, (n) => { n.Type = s.Type === 'DELETE' ? 'COPY' : 'DELETE'; })]),
  [{ Type: 'DELETE' }], [{ Type: 'DELETE', DeleteStepDetails: {} }], [{ ...DELETE_STEP, TagStepDetails: TAG_STEP.TagStepDetails }],
  [DELETE_STEP, DELETE_STEP], [{ Type: 'BOGUS', DeleteStepDetails: { Name: 'x' } }],
];

function* gWorkflow(base: Props): Gen {
  for (const s of STEPS_VALUES) yield ['steps', { ...clone(base), Steps: clone(s) }];
  for (const s of STEPS_VALUES.slice(0, 12)) yield ['on-exception-steps', { ...clone(base), OnExceptionSteps: clone(s) }];
  for (const d of ['', 'workflow', 'a-b_c d', a(256), a(257), 'bad!', 'ワーク']) yield ['description', { ...clone(base), Description: d }];
  for (const v of [[], ['arn:aws:logs:us-east-1:123456789012:log-group:cdkpf-transfer-nope:*'], ['not-an-arn']]) yield ['structured-logs', { ...clone(base), StructuredLogDestinations: v }];
  for (const t of TAG_VALUES) yield ['tags', { ...clone(base), Tags: clone(t) }];
}

function* gProfile(base: Props, t: any): Gen {
  for (const v of ['', 'x', a(128), a(129), 'a b', 'あ', '"quoted"']) yield ['as2-id', { ...clone(base), As2Id: v }];
  for (const v of ['LOCAL', 'PARTNER', 'local', 'BOGUS']) yield ['profile-type', { ...clone(base), ProfileType: v }];
  for (const v of [[], ['cert-0123456789abcdef0'], ['bogus']]) yield ['certificate-ids', { ...clone(base), CertificateIds: v }];
  void t;
  for (const tg of TAG_VALUES) yield ['tags', { ...clone(base), Tags: clone(tg) }];
}

/** プロファイルにテンプレートの中の証明書をつなぐ（種類ごと、2 つ、同じ用途を 2 つ）。 */
function* gProfileCerts(t: any, id: string): Iterable<Mutant> {
  const p = pems();
  const n = clone(t);
  const cert = (usage: string, body = p.cert, key?: string) => ({ Type: TYPE_OF('certificate'), Properties: { Usage: usage, Certificate: body, ...(key ? { PrivateKey: key } : {}) } });
  n.Resources.CSign = cert('SIGNING');
  n.Resources.CEnc = cert('ENCRYPTION', p.cert2);
  n.Resources.CSignKey = cert('SIGNING', p.cert, p.key);
  n.Resources.CTls = cert('TLS', p.cert2);
  const ids = (...xs: string[]) => xs.map((x) => ({ Ref: x }));
  for (const v of [ids('CSign'), ids('CEnc'), ids('CSignKey'), ids('CTls'), ids('CSign', 'CEnc'), ids('CSignKey', 'CEnc'), ids('CSign', 'CSignKey'), ids('CSign', 'CSign'), ids('CSign', 'CEnc', 'CTls')]) {
    yield ['profile-certificates', withProps(n, id, { ...propsAt(n, id), CertificateIds: v })];
  }
}

function* gCertificate(base: Props): Gen {
  const p = pems();
  for (const u of ['SIGNING', 'ENCRYPTION', 'TLS', 'signing', 'BOGUS']) yield ['usage', { ...clone(base), Usage: u }];
  for (const u of ['SIGNING', 'ENCRYPTION', 'TLS']) yield ['usage-with-key', { ...clone(base), Usage: u, PrivateKey: p.key }];
  yield ['certificate-body', { ...clone(base), Certificate: 'not a certificate' }];
  yield ['certificate-body', { ...clone(base), Certificate: p.cert.replace(/\n/g, '') }];
  yield ['certificate-body', { ...clone(base), Certificate: `${p.cert}${p.cert2}` }];
  yield ['private-key', { ...clone(base), Certificate: p.cert2, PrivateKey: p.key }];
  yield ['private-key', { ...clone(base), PrivateKey: 'not a key' }];
  yield ['chain', { ...clone(base), CertificateChain: p.cert2 }];
  yield ['chain', { ...clone(base), CertificateChain: 'not a chain' }];
  for (const [ad, id] of [['2030-01-01T00:00:00Z', undefined], [undefined, '2030-01-01T00:00:00Z'], ['2030-01-01T00:00:00Z', '2029-01-01T00:00:00Z'],
    ['2020-01-01T00:00:00Z', '2021-01-01T00:00:00Z'], ['2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'], ['1990-01-01T00:00:00Z', '2099-01-01T00:00:00Z']]) {
    const n = clone(base);
    if (ad) n.ActiveDate = ad;
    if (id) n.InactiveDate = id;
    yield ['dates', n];
  }
  for (const d of ['d', a(200), a(201), 'a b', 'ü']) yield ['description', { ...clone(base), Description: d }];
  for (const t of TAG_VALUES) yield ['tags', { ...clone(base), Tags: clone(t) }];
}

const SECRET = `arn:aws:secretsmanager:us-east-1:${TEMPLATE_ACCOUNT}:secret:cdkpf-AbCdEf`;
function* gConnector(base: Props): Gen {
  for (const u of ['sftp://cdkpf.example.com', 'sftp://cdkpf.example.com:2222', 'sftp://198.51.100.1', 'https://cdkpf.example.com', 'http://cdkpf.example.com',
    'cdkpf.example.com', '', `sftp://${a(250)}.com`, 'sftp://cdkpf.example.com/path', 'ftp://cdkpf.example.com']) yield ['url', { ...clone(base), Url: u }];
  const sftp = (patch: Props) => ({ UserSecretId: SECRET, TrustedHostKeys: [SSH_KEY], ...patch });
  for (const s of [sftp({}), sftp({ TrustedHostKeys: [] }), { UserSecretId: SECRET }, { TrustedHostKeys: [SSH_KEY] }, {},
    sftp({ TrustedHostKeys: Array.from({ length: 10 }, () => SSH_KEY) }), sftp({ TrustedHostKeys: Array.from({ length: 11 }, () => SSH_KEY) }),
    sftp({ TrustedHostKeys: ['not-a-key'] }), sftp({ TrustedHostKeys: ['cdkpf.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGbV0Hk5O1m9k0b3c0aGJ3Y2xvdWRwcmVmbGlnaHR0ZXN0a2V5'] }),
    ...[0, 1, 5, 6].map((m) => sftp({ MaxConcurrentConnections: m })),
    sftp({ OrderedUserSecretVersionStages: ['AWSCURRENT'] }), sftp({ OrderedUserSecretVersionStages: ['AWSCURRENT', 'AWSPREVIOUS'] }),
    sftp({ OrderedUserSecretVersionStages: ['AWSCURRENT', 'AWSPREVIOUS', 'X'] }), sftp({ OrderedUserSecretVersionStages: [] }),
    sftp({ UserSecretId: 'cdkpf-secret-name' }), sftp({ UserSecretId: '' })]) {
    const n = clone(base);
    delete n.As2Config;
    n.SftpConfig = clone(s);
    yield ['sftp-config', n];
  }
  for (const v of ['TransferSFTPConnectorSecurityPolicy-2024-03', 'TransferSFTPConnectorSecurityPolicy-2023-07', 'TransferSFTPConnectorSecurityPolicy-FIPS-2024-10',
    'TransferSFTPConnectorSecurityPolicy-Bogus', 'TransferSecurityPolicy-2024-01', '']) yield ['security-policy', { ...clone(base), SecurityPolicyName: v }];
  for (const v of ['', ROLE, 'not-an-arn']) yield ['logging-role', { ...clone(base), LoggingRole: v }];
  for (const v of ['not-an-arn', 'arn:aws:iam::123456789012:user/u']) yield ['access-role', { ...clone(base), AccessRole: v }];
  for (const v of ['IPV4', 'DUALSTACK', 'BOGUS']) yield ['ip-address-type', { ...clone(base), IpAddressType: v }];
  for (const v of [{ VpcLattice: { ResourceConfigurationArn: 'arn:aws:vpc-lattice:us-east-1:123456789012:resourceconfiguration/rcfg-0123456789abcdef0' } },
    { VpcLattice: { ResourceConfigurationArn: 'arn:aws:vpc-lattice:us-east-1:123456789012:resourceconfiguration/rcfg-0123456789abcdef0', PortNumber: 22 } },
    { VpcLattice: { ResourceConfigurationArn: 'arn:aws:vpc-lattice:us-east-1:123456789012:resourceconfiguration/rcfg-0123456789abcdef0', PortNumber: 0 } }]) {
    yield ['egress-config', { ...clone(base), EgressConfig: clone(v) }];
    const n = clone(base); delete n.Url; n.EgressConfig = clone(v); yield ['egress-config-no-url', n];
  }
  { const n = clone(base); delete n.SftpConfig; delete n.As2Config; yield ['no-config', n]; }
  for (const t of TAG_VALUES) yield ['tags', { ...clone(base), Tags: clone(t) }];
}

/** AS2 コネクタ（ローカルとパートナーのプロファイルをテンプレートに足す）。 */
function* gAs2Connector(t: any, id: string): Iterable<Mutant> {
  const n = clone(t);
  n.Resources.CLocal = { Type: TYPE_OF('profile'), Properties: { As2Id: 'cdkpf-local', ProfileType: 'LOCAL' } };
  n.Resources.CPartner = { Type: TYPE_OF('profile'), Properties: { As2Id: 'cdkpf-partner', ProfileType: 'PARTNER' } };
  const base: Props = { ...propsAt(n, id) };
  delete base.SftpConfig;
  base.Url = 'https://cdkpf.example.com/as2';
  const as2 = (patch: Props) => ({ LocalProfileId: { Ref: 'CLocal' }, PartnerProfileId: { Ref: 'CPartner' }, Compression: 'ZLIB', EncryptionAlgorithm: 'AES128_CBC',
    SigningAlgorithm: 'SHA256', MdnSigningAlgorithm: 'NONE', MdnResponse: 'NONE', ...patch });
  const drop = (k: string) => { const x: Props = as2({}); delete x[k]; return x; };
  const configs: Props[] = [as2({}), drop('Compression'), drop('EncryptionAlgorithm'), drop('SigningAlgorithm'), drop('MdnSigningAlgorithm'), drop('MdnResponse'),
    drop('LocalProfileId'), drop('PartnerProfileId'), as2({ LocalProfileId: { Ref: 'CPartner' }, PartnerProfileId: { Ref: 'CLocal' } }),
    as2({ LocalProfileId: { Ref: 'CLocal' }, PartnerProfileId: { Ref: 'CLocal' } }),
    ...['AES192_CBC', 'AES256_CBC', 'DES_EDE3_CBC', 'NONE'].map((e) => as2({ EncryptionAlgorithm: e })),
    ...['SHA1', 'SHA384', 'SHA512', 'NONE'].map((s) => as2({ SigningAlgorithm: s })),
    ...['SHA256', 'DEFAULT', 'SHA1'].map((s) => as2({ MdnSigningAlgorithm: s })),
    as2({ MdnResponse: 'SYNC' }), as2({ MdnResponse: 'SYNC', MdnSigningAlgorithm: 'SHA256' }), as2({ MdnResponse: 'ASYNC' }),
    as2({ MdnResponse: 'ASYNC', AsyncMdnConfig: { Url: 'https://cdkpf.example.com/mdn', ServerIds: ['s-0123456789abcdef0'] } }),
    as2({ AsyncMdnConfig: { Url: 'https://cdkpf.example.com/mdn', ServerIds: ['s-0123456789abcdef0'] } }),
    as2({ EncryptionAlgorithm: 'NONE', SigningAlgorithm: 'NONE' }), as2({ Compression: 'DISABLED' }), as2({ MessageSubject: '' }), as2({ MessageSubject: a(1024) }),
    as2({ MessageSubject: a(1025) }), as2({ BasicAuthSecretId: SECRET }), as2({ BasicAuthSecretId: '' }), as2({ PreserveContentType: 'ENABLED' }),
    as2({ EncryptionAlgorithm: 'NONE' })];
  for (const c of configs) yield ['as2-config', withProps(n, id, { ...base, As2Config: c })];
  for (const u of ['http://cdkpf.example.com/as2', 'sftp://cdkpf.example.com', 'https://cdkpf.example.com:8443/as2']) yield ['as2-url', withProps(n, id, { ...base, Url: u, As2Config: as2({}) })];
  yield ['as2-and-sftp', withProps(n, id, { ...base, As2Config: as2({}), SftpConfig: { UserSecretId: SECRET, TrustedHostKeys: [SSH_KEY] } })];
}

function* gAgreement(base: Props): Gen {
  for (const v of ['', '/', '/cdkpf-bucket', '/cdkpf-bucket/in', 'cdkpf-bucket', `/${a(1023)}`, `/${a(1024)}`]) yield ['base-directory', { ...clone(base), BaseDirectory: v }];
  const dirs = { FailedFilesDirectory: '/cdkpf-bucket/failed', MdnFilesDirectory: '/cdkpf-bucket/mdn', PayloadFilesDirectory: '/cdkpf-bucket/payload', StatusFilesDirectory: '/cdkpf-bucket/status', TemporaryFilesDirectory: '/cdkpf-bucket/tmp' };
  const noBase = (cd: Props) => { const n = clone(base); delete n.BaseDirectory; n.CustomDirectories = cd; return n; };
  yield ['custom-directories', noBase(dirs)];
  yield ['custom-directories', { ...clone(base), CustomDirectories: dirs }];
  yield ['custom-directories', noBase({ ...dirs, MdnFilesDirectory: 'relative' })];
  for (const k of Object.keys(dirs)) { const d: Props = { ...dirs }; delete d[k]; yield ['custom-directories', noBase(d)]; }
  { const n = clone(base); delete n.BaseDirectory; yield ['no-directory', n]; }
  for (const v of ['ACTIVE', 'INACTIVE', 'BOGUS']) yield ['status', { ...clone(base), Status: v }];
  for (const v of ['ENABLED', 'DISABLED', 'BOGUS']) yield ['preserve-filename', { ...clone(base), PreserveFilename: v }];
  for (const v of ['ENABLED', 'DISABLED', 'BOGUS']) yield ['enforce-signing', { ...clone(base), EnforceMessageSigning: v }];
  for (const v of ['d', a(200), a(201), 'a b']) yield ['description', { ...clone(base), Description: v }];
  yield ['profiles', { ...clone(base), LocalProfileId: base.PartnerProfileId, PartnerProfileId: base.LocalProfileId }];
  yield ['profiles', { ...clone(base), PartnerProfileId: base.LocalProfileId }];
  yield ['profiles', { ...clone(base), LocalProfileId: 'p-0123456789abcdef0' }];
  for (const v of ['not-an-arn']) yield ['access-role', { ...clone(base), AccessRole: v }];
  for (const t of TAG_VALUES) yield ['tags', { ...clone(base), Tags: clone(t) }];
}

/** 協定のサーバーの形を変える（AS2 でないサーバー、公開エンドポイント）。 */
function* gAgreementServer(t: any, serverId: string): Iterable<Mutant> {
  for (const v of [{ Protocols: ['SFTP'] }, { Protocols: ['AS2'], EndpointType: 'PUBLIC', EndpointDetails: undefined }, { Protocols: ['SFTP', 'AS2'] }]) {
    const n = clone(t);
    const p = { ...propsAt(n, serverId), ...clone(v) };
    for (const k of Object.keys(p)) if (p[k] === undefined) delete p[k];
    yield ['agreement-server', withProps(n, serverId, p)];
  }
}

/** fail から pass への差分を 1 か所ずつ持ち込む。 */
function* gFromFail(pass: Props, fail: Props): Gen {
  const leaves = (v: unknown, at: string[] = []): [string[], unknown][] => (isObj(v) && Object.keys(v).length
    ? Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k])) : [[at, v]]);
  const get = (o: unknown, at: string[]) => at.reduce<any>((x, k) => (isObj(x) ? x[k] : undefined), o);
  for (const [at, v] of leaves(fail)) {
    if (!at.length || JSON.stringify(get(pass, at)) === JSON.stringify(v)) continue;
    yield ['from-fail', setAt(pass, at, v)];
  }
  for (const [at] of leaves(pass)) if (at.length && get(fail, at) === undefined) yield ['from-fail-omission', deleteAt(pass, at)];
}

function* gOmission(base: Props): Gen {
  for (const at of nodes(base)) yield ['omission', deleteAt(base, at)];
}

const transferIds = (t: any): string[] => Object.keys(t?.Resources ?? {}).filter((x) => KIND_OF[t.Resources[x]?.Type] !== undefined).sort();

/** 1 つのリソースの値の変異（種類ごと）。 */
function* valueMutants(t: any, id: string): Iterable<Mutant> {
  const kind = KIND_OF[t.Resources[id].Type];
  const base = clone(propsAt(t, id));
  for (const [k, p] of gOmission(base)) yield [k, withProps(t, id, p)];
  const g: Record<Kind, ((b: Props, t: any) => Gen) | undefined> = {
    server: gServer, user: gUser, workflow: gWorkflow, profile: gProfile, certificate: gCertificate, connector: gConnector, agreement: gAgreement,
  };
  const f = g[kind];
  if (f) for (const [k, p] of f(base, t)) yield [`${kind}:${k}`, withProps(t, id, p)];
  if (kind === 'server') yield* gServerRefs(t, id);
  if (kind === 'profile') yield* gProfileCerts(t, id);
  if (kind === 'connector' && base.SftpConfig !== undefined) yield* gAs2Connector(t, id);
  if (kind === 'agreement' && isObj(base.ServerId) && Array.isArray(base.ServerId['Fn::GetAtt'])) yield* gAgreementServer(t, base.ServerId['Fn::GetAtt'][0]);
}

// ---------------------------------------------------------------- known gaps

export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const transfer: ApiFamily = {
  name: 'transfer',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-transfer-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = transferIds(pass);
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (ft && ft.Type === pass.Resources[id].Type) for (const [k, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [k, withProps(pass, id, p)];
    }
    for (const id of ids) yield* valueMutants(pass, id);
    // ほかの種類の最小のリソースを足し、その値も変える（サーバーのルールしか無いときも全種類の入力を見せる）
    const server = ids.find((x) => KIND_OF[pass.Resources[x].Type] === 'server');
    const kinds = new Set(ids.map((x) => KIND_OF[pass.Resources[x].Type]));
    for (const other of ORDER) {
      if (kinds.has(other)) continue;
      const add = minimal(other, server);
      if (!Object.keys(add).length) continue;
      const n = clone(pass);
      Object.assign(n.Resources, clone(add));
      yield ['cross-type', n];
      const main = Object.keys(add).find((x) => KIND_OF[add[x].Type] === other)!;
      for (const [k, m] of valueMutants(n, main)) yield [`cross-${k}`, m];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    const ids = transferIds(template);
    for (const id of ids) {
      if (ids.length > 1) { const n = clone(template); delete n.Resources[id]; yield [`remove ${id}`, n]; }
      const props = propsAt(template, id);
      for (const at of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(transferIds(template).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
