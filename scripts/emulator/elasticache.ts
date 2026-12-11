/**
 * emulator-sweep の ElastiCache ファミリー（レプリケーショングループ・キャッシュクラスター・サーバーレスキャッシュ・
 * パラメータグループ・サブネットグループ・ユーザー・ユーザーグループ）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの ElastiCache リソースを依存の順に API で作る:
 *   AWS::ElastiCache::User             -> CreateUser（active まで待つ）、DescribeUsers で往復
 *   AWS::ElastiCache::UserGroup        -> CreateUserGroup（active まで待つ）、DescribeUserGroups で往復
 *   AWS::ElastiCache::ParameterGroup   -> CreateCacheParameterGroup（+ Properties を 20 個ずつ ModifyCacheParameterGroup）、
 *                                         DescribeCacheParameterGroups / DescribeCacheParameters（Source=user）で往復
 *   AWS::ElastiCache::SubnetGroup      -> CreateCacheSubnetGroup（Description -> CacheSubnetGroupDescription）、
 *                                         DescribeCacheSubnetGroups で往復
 *   AWS::ElastiCache::ReplicationGroup -> CreateReplicationGroup（available まで待つ。SnapshottingClusterId は作成の入力に無いので
 *                                         そのあと ModifyReplicationGroup）、DescribeReplicationGroups で往復
 *   AWS::ElastiCache::CacheCluster     -> CreateCacheCluster（ClusterName -> CacheClusterId、VpcSecurityGroupIds -> SecurityGroupIds、
 *                                         available まで待つ）、DescribeCacheClusters で往復
 *   AWS::ElastiCache::ServerlessCache  -> CreateServerlessCache（available まで待つ。CloudFormation にしか無い FinalSnapshotName と
 *                                         読み取り専用の Endpoint / ReaderEndpoint は落とす）、DescribeServerlessCaches で往復
 * 待つのは CloudFormation が待つから（create-failed などの終わりの状態は作成失敗なので拒否と数える）。
 * CloudFormation のレジストリスキーマ（aws-elasticache-*.json）と SDK のモデル（client-elasticache）を 2026-12-11 に
 * 機械的に突き合わせて、名前の違いは上の 4 つだけと確かめた。モデルに無い項目は MapperError。
 *
 * CloudFormation のハンドラーがする変換（2026-09 以降のベンチの実測による）:
 *   - レプリケーショングループの AutomaticFailoverEnabled は、書かれていなければ true として送る（ハンドラーの既定。
 *     pf-elasticache-replication-group-clusters の fail.single-cluster-failover-unset が実測）。
 *   - NumCacheClusters と NumNodeGroups / ReplicasPerNodeGroup / NodeGroupConfiguration を同時に書くのはハンドラーが
 *     自分で拒む（`Property NumCacheCluster cannot be defined along with ...`）。API の入力ではないので MapperError。
 * 名前（ReplicationGroupId ほか）が無ければ CloudFormation と同じく生成する。書かれた名前は英字と数字を同じ種類の
 * 乱数の文字に替えて送る（長さとほかの文字は残すので書式の検査はそのまま効く。`default` の綴りは残す）。
 *
 * テンプレートのほかのリソース:
 *   AWS::EC2::VPC / Subnet / SecurityGroup -> エミュレータの EC2 に本当に作る（エミュレータは在るかを見る:
 *     `Some input subnets in :[...] are invalid.`、`Some security group Id not recognized by EC2`、2026-12-11 に実測）
 *   AWS::KMS::Key / AWS::SNS::Topic / AWS::Logs::LogGroup / AWS::KinesisFirehose::DeliveryStream -> 形だけ正しい値の
 *     スタンドイン（エミュレータ 1.0.1111 は KMS キーも SNS トピックも在るかを見ない。2026-12-11 に実測）
 *   それ以外と Condition 付きのリソースは MapperError。
 * テンプレートの外（アカウントの状態）にあるユーザーグループを UserGroupIds / UserGroupId が名指ししていれば、その名前で
 * `default` ユーザーだけのグループを先に作る（エミュレータは在るかを見る: `UserGroupNotFound`、実測）。
 */
import { createHash, randomBytes, randomInt } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency / bundledDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateSecurityGroupCommand, CreateSubnetCommand, CreateVpcCommand, DeleteSecurityGroupCommand, DeleteSubnetCommand, DeleteVpcCommand, EC2Client,
} from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as ecSdk from '@aws-sdk/client-elasticache';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateCacheClusterCommand, CreateCacheParameterGroupCommand, CreateCacheSubnetGroupCommand, CreateReplicationGroupCommand, CreateServerlessCacheCommand,
  CreateUserCommand, CreateUserGroupCommand, DeleteCacheClusterCommand, DeleteCacheParameterGroupCommand, DeleteCacheSubnetGroupCommand,
  DeleteReplicationGroupCommand, DeleteServerlessCacheCommand, DeleteUserCommand, DeleteUserGroupCommand, DescribeCacheClustersCommand,
  DescribeCacheParameterGroupsCommand, DescribeCacheParametersCommand, DescribeCacheSubnetGroupsCommand, DescribeReplicationGroupsCommand,
  DescribeServerlessCachesCommand, DescribeUserGroupsCommand, DescribeUsersCommand, ElastiCacheClient, ModifyCacheParameterGroupCommand,
  ModifyReplicationGroupCommand,
} from '@aws-sdk/client-elasticache';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';

// ---------------------------------------------------------------- constants

export const RG = 'AWS::ElastiCache::ReplicationGroup';
export const CC = 'AWS::ElastiCache::CacheCluster';
export const SLC = 'AWS::ElastiCache::ServerlessCache';
export const PG = 'AWS::ElastiCache::ParameterGroup';
export const SNG = 'AWS::ElastiCache::SubnetGroup';
export const USER = 'AWS::ElastiCache::User';
export const UG = 'AWS::ElastiCache::UserGroup';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const KEY = 'AWS::KMS::Key';
const TOPIC = 'AWS::SNS::Topic';
const LOG_GROUP = 'AWS::Logs::LogGroup';
const FIREHOSE = 'AWS::KinesisFirehose::DeliveryStream';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];
/** AWS::StackId の代わり（ServerlessCacheName をスタック ID から作るテンプレートがある）。 */
const STACK_ID = `arn:aws:cloudformation:${REGION}:${EMULATOR_ACCOUNT}:stack/cdkpf/5f3c9a10-1111-2222-3333-444455556666`;

/** 作る順（参照される側が先）。 */
export type Kind = 'user' | 'ug' | 'pg' | 'sng' | 'rg' | 'cc' | 'slc';
const KINDS: readonly Kind[] = ['user', 'ug', 'pg', 'sng', 'rg', 'cc', 'slc'];
export const KIND_OF: Readonly<Record<string, Kind>> = { [USER]: 'user', [UG]: 'ug', [PG]: 'pg', [SNG]: 'sng', [RG]: 'rg', [CC]: 'cc', [SLC]: 'slc' };
/** 種類ごとの名前の項目（Ref が返す値）。 */
export const NAME_FIELD: Readonly<Record<Kind, string>> = {
  user: 'UserId', ug: 'UserGroupId', pg: 'CacheParameterGroupName', sng: 'CacheSubnetGroupName', rg: 'ReplicationGroupId', cc: 'CacheClusterId', slc: 'ServerlessCacheName',
};
/** ElastiCache の ARN の資源の種類（GetAtt Arn 用）。 */
const ARN_KIND: Readonly<Record<Kind, string>> = { user: 'user', ug: 'usergroup', pg: 'parametergroup', sng: 'subnetgroup', rg: 'replicationgroup', cc: 'cluster', slc: 'serverlesscache' };

/** 呼び出しのときに本物の値に替えるトークン（API 入力の重複排除・JSONL にはトークンのまま残る）。 */
export const refToken = (id: string) => `\${cdkpf:ref:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(ref|arn):([^}]+)\}/g;
/** CloudFormation が生成する名前の代わり（小文字・数字・ハイフン。call で乱数に替える）。 */
export const nameToken = (id: string) => `cdkpf-${id.toLowerCase().replace(/[^a-z0-9]/g, '')}-gen`;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
  'AWS::StackId': STACK_ID,
};

const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);

/** 形だけ正しい値のスタンドイン（エミュレータが在るかを見ないもの）。 */
export function standIn(type: string, id: string, attr?: string): string | undefined {
  const uuid = () => { const h = hexOf(id, 32); return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`; };
  switch (type) {
    case KEY:
      if (attr === undefined || attr === 'KeyId') return uuid();
      return attr === 'Arn' ? `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/${uuid()}` : undefined;
    case TOPIC:
      return attr === undefined || attr === 'TopicArn' ? `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:cdkpf-${id}` : undefined;
    case LOG_GROUP:
      if (attr === undefined) return `cdkpf-${id}`;
      return attr === 'Arn' ? `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:cdkpf-${id}:*` : undefined;
    case FIREHOSE:
      if (attr === undefined) return `cdkpf-${id}`;
      return attr === 'Arn' ? `arn:aws:firehose:${REGION}:${EMULATOR_ACCOUNT}:deliverystream/cdkpf-${id}` : undefined;
    default: return undefined;
  }
}

/** エミュレータに本当に作るもの（ElastiCache のリソースと EC2 の前提）の Ref / GetAtt。 */
function realRef(type: string, id: string, attr?: string): string | undefined {
  const k = KIND_OF[type];
  if (k !== undefined) {
    if (attr === undefined) return refToken(id);
    return attr === 'Arn' || attr === 'ARN' ? arnToken(id) : undefined;
  }
  switch (type) {
    case VPC: return attr === undefined || attr === 'VpcId' ? refToken(id) : undefined;
    case SUBNET: return attr === undefined || attr === 'SubnetId' ? refToken(id) : undefined;
    case SG: return attr === undefined || attr === 'GroupId' ? refToken(id) : undefined;
    default: return undefined;
  }
}

/** 値の中の組み込み関数を解決する（擬似パラメータ、スタンドイン、作るもののトークン）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const ref = (id: string, attr?: string): string | undefined => {
    const t = resources[id]?.Type;
    if (typeof t !== 'string') return undefined;
    return realRef(t, id, attr) ?? standIn(t, id, attr);
  };
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? ref(v.Ref) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? ref(id, attr) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAZs') {
    const r = v['Fn::GetAZs'];
    if (r === '' || r === REGION || (isObj(r) && r.Ref === 'AWS::Region')) return [...AZS];
    throw new MapperError(`${where}: Fn::GetAZs of another Region`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Select') {
    const s = v['Fn::Select'];
    if (!Array.isArray(s) || s.length !== 2) throw new MapperError(`${where}: malformed Fn::Select`);
    const i = Number(resolveValue(s[0], resources, `${where}.Fn::Select[0]`));
    const list = resolveValue(s[1], resources, `${where}.Fn::Select[1]`);
    if (!Array.isArray(list) || !Number.isInteger(i) || i < 0 || i >= list.length) throw new MapperError(`${where}: Fn::Select out of range`);
    return list[i];
  }
  if (keys.length === 1 && keys[0] === 'Fn::Split') {
    const s = v['Fn::Split'];
    if (!Array.isArray(s) || s.length !== 2 || typeof s[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Split`);
    const str = resolveValue(s[1], resources, `${where}.Fn::Split[1]`);
    if (typeof str !== 'string') throw new MapperError(`${where}: Fn::Split of a non-string`);
    return str.split(s[0]);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      const r = ref(id, attr);
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], resources, `${where}.Fn::Join`);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/** CloudFormation の名前と API の名前が違う項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  CreateCacheClusterMessage: { ClusterName: 'CacheClusterId', VpcSecurityGroupIds: 'SecurityGroupIds' },
  CreateCacheSubnetGroupMessage: { Description: 'CacheSubnetGroupDescription' },
};

/** CloudFormation にしか無い項目（削除のふるまいだけを決めるもの、読み取り専用の値）。 */
export const CFN_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateServerlessCacheRequest: ['FinalSnapshotName', 'Endpoint', 'ReaderEndpoint'],
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && (typeof x[0] === 'function' || typeof x[0] === 'number') && isObj(x[1])) return deref(x[0]);
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s === 0) {
      if (typeof v === 'string') return v;
      if (typeof v === 'number' || typeof v === 'boolean') return String(v);
      throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
    }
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
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const renames = RENAMES[s[2]] ?? {};
    const drop = CFN_ONLY[s[2]] ?? [];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (drop.includes(k)) continue;
      const api = renames[k] ?? k;
      const i = names.indexOf(api);
      if (i < 0 || (renames[k] === undefined && Object.values(renames).includes(api))) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      if (api in out) throw new MapperError(`${where}: ${k} given twice`);
      out[api] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const S = (name: string): any => (ecSdk as any)[`${name}$`];

/** API の項目で、CloudFormation のテンプレートからは書けないもの（CloudFormation のスキーマに無い）。 */
const API_ONLY: Readonly<Record<Kind, readonly string[]>> = {
  rg: ['ServerlessCacheSnapshotName'],
  cc: ['ReplicationGroupId', 'AuthToken', 'OutpostMode', 'PreferredOutpostArn', 'PreferredOutpostArns', 'CacheClusterId', 'SecurityGroupIds'],
  slc: ['Integrations'],
  pg: ['CacheParameterGroupName'],
  sng: ['CacheSubnetGroupDescription'],
  user: [],
  ug: [],
};

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** 作成の入力。 */
  readonly input: Record<string, unknown>;
  /** 作成のあとの呼び出し（パラメータ、SnapshottingClusterId）。 */
  readonly after?: Record<string, unknown>[];
}

export interface Prereq { readonly logicalId: string; readonly type: string; readonly input: Record<string, unknown> }

export interface ElastiCacheApiInput {
  /** エミュレータの EC2 に先に作るもの（VPC、サブネット、セキュリティグループの順）。 */
  readonly prereqs: Prereq[];
  /** テンプレートの外にあり名指しされているユーザーグループ（先に default ユーザーだけのグループを作る）。 */
  readonly accountState: { readonly userGroup: string }[];
  /** 作る順（種類の順、同じ種類の中は論理 ID 順）。 */
  readonly calls: ResourceCall[];
}

function mapParameters(v: unknown, where: string): Record<string, unknown>[] {
  if (!isObj(v)) throw new MapperError(`${where}: not a map`);
  const params = Object.entries(v).map(([k, x]) => {
    if (typeof x !== 'string' && typeof x !== 'number' && typeof x !== 'boolean') throw new MapperError(`${where}.${k}: not a scalar`);
    return { ParameterName: k, ParameterValue: String(x) };
  });
  const out: Record<string, unknown>[] = [];
  for (let i = 0; i < params.length; i += 20) out.push({ ParameterNameValues: params.slice(i, i + 20) });
  return out;
}

const STRUCT: Readonly<Record<Kind, string>> = {
  rg: 'CreateReplicationGroupMessage', cc: 'CreateCacheClusterMessage', slc: 'CreateServerlessCacheRequest', pg: 'CreateCacheParameterGroupMessage',
  sng: 'CreateCacheSubnetGroupMessage', user: 'CreateUserMessage', ug: 'CreateUserGroupMessage',
};

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const raw = props === undefined ? {} : props;
  if (!isObj(raw)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  // API にしか無い綴りは CloudFormation のテンプレートには書けない
  const apiOnly = Object.keys(raw).filter((k) => API_ONLY[kind].includes(k) && !(RENAMES[STRUCT[kind]] ?? {})[k]);
  if (apiOnly.length) throw new MapperError(`unhandled fields in ${where}: ${apiOnly.sort().join(', ')}`);
  const p = resolveValue(raw, resources, where) as Record<string, any>;
  let input: Record<string, unknown>;
  const after: Record<string, unknown>[] = [];
  switch (kind) {
    case 'pg': {
      const { Properties, ...rest } = p;
      input = toShape(rest, S(STRUCT.pg), where) as Record<string, unknown>;
      if (Properties !== undefined) after.push(...mapParameters(Properties, `${where}.Properties`));
      break;
    }
    case 'rg': {
      const { SnapshottingClusterId, ...rest } = p;
      input = toShape(rest, S(STRUCT.rg), where) as Record<string, unknown>;
      const clusterMode = ['NumNodeGroups', 'ReplicasPerNodeGroup', 'NodeGroupConfiguration'].filter((k) => input[k] !== undefined);
      if (input.NumCacheClusters !== undefined && clusterMode.length) {
        throw new MapperError(`${where}: NumCacheClusters with ${clusterMode.join(', ')} is refused by the CloudFormation handler itself, not an API input`);
      }
      // CloudFormation のハンドラーは AutomaticFailoverEnabled が無ければ true にする（ベンチの実測）
      if (input.AutomaticFailoverEnabled === undefined) input.AutomaticFailoverEnabled = true;
      if (SnapshottingClusterId !== undefined) after.push({ SnapshottingClusterId: toShape(SnapshottingClusterId, 0, `${where}.SnapshottingClusterId`), ApplyImmediately: true });
      break;
    }
    default: input = toShape(p, S(STRUCT[kind]), where) as Record<string, unknown>; break;
  }
  const nf = NAME_FIELD[kind];
  // 名前は API では必須。CloudFormation は書かれていなければ生成する
  if (input[nf] === undefined) input[nf] = nameToken(logicalId);
  return { logicalId, kind, input, ...(after.length ? { after } : {}) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'UpdatePolicy', 'Condition'];
const STAND_IN_TYPES = new Set([KEY, TOPIC, LOG_GROUP, FIREHOSE]);
/** 前提として作るリソースが受け付ける項目（それ以外は MapperError。Tags は送らない）。 */
const PREREQ_FIELDS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['CidrBlock', 'Tags', 'EnableDnsHostnames', 'EnableDnsSupport'],
  [SUBNET]: ['VpcId', 'CidrBlock', 'AvailabilityZone', 'Tags'],
  [SG]: ['GroupDescription', 'GroupName', 'VpcId', 'Tags'],
};
const PREREQ_ORDER = [VPC, SUBNET, SG];

function mapPrereq(type: string, props: unknown, logicalId: string, resources: Record<string, any>): Prereq {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const unknown = Object.keys(p).filter((k) => !PREREQ_FIELDS[type].includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${logicalId}.Properties: ${unknown.sort().join(', ')}`);
  const r = resolveValue(p, resources, `${logicalId}.Properties`) as Record<string, any>;
  const { Tags: _t, EnableDnsHostnames: _h, EnableDnsSupport: _s, ...input } = r;
  return { logicalId, type, input };
}

export function toApiInput(template: any): ElastiCacheApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const calls: ResourceCall[] = [];
  const prereqs: Prereq[] = [];
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const type = String(r.Type);
    if (STAND_IN_TYPES.has(type)) continue;
    if (PREREQ_FIELDS[type]) { prereqs.push(mapPrereq(type, r.Properties, id, resources)); continue; }
    calls.push(mapResource(type, r.Properties, id, resources));
  }
  if (!calls.length) throw new MapperError('no AWS::ElastiCache resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  prereqs.sort((a, b) => PREREQ_ORDER.indexOf(a.type) - PREREQ_ORDER.indexOf(b.type) || a.logicalId.localeCompare(b.logicalId));
  // テンプレートの外のユーザーグループ
  const groups = new Set(calls.filter((c) => c.kind === 'ug').map((c) => String(c.input.UserGroupId).toLowerCase()));
  const accountState: { userGroup: string }[] = [];
  for (const c of calls) {
    const named = c.kind === 'rg' ? c.input.UserGroupIds : c.kind === 'slc' ? [c.input.UserGroupId] : [];
    for (const g of Array.isArray(named) ? named : []) {
      if (typeof g === 'string' && !g.includes('${cdkpf:') && !groups.has(g.toLowerCase())) {
        groups.add(g.toLowerCase());
        accountState.push({ userGroup: g });
      }
    }
  }
  return { prereqs, accountState, calls };
}

// ---------------------------------------------------------------- names

/**
 * 書かれた名前の英字と数字を、同じ種類（大文字・小文字・数字）の乱数の文字に替える。長さとほかの文字は残す。
 * `default` の綴り（予約されたユーザー名・ユーザー ID、`default.` で始まるパラメータグループ名）は残す。
 */
export function rerandomize(name: string): string {
  const keep = new Array(name.length).fill(false);
  const lower = name.toLowerCase();
  for (let i = lower.indexOf('default'); i >= 0; i = lower.indexOf('default', i + 1)) for (let j = i; j < i + 7; j++) keep[j] = true;
  const pick = (set: string) => set[randomInt(set.length)];
  return [...name].map((ch, i) => {
    if (keep[i]) return ch;
    if (/[a-z]/.test(ch)) return pick('abcdefghijklmnopqrstuvwxyz');
    if (/[A-Z]/.test(ch)) return pick('ABCDEFGHIJKLMNOPQRSTUVWXYZ');
    if (/[0-9]/.test(ch)) return pick('0123456789');
    return ch;
  }).join('');
}

/** 名前の置き換え表（書かれた名前と生成の名前 -> 送る名前）。小文字の比較で引く。 */
export function nameMap(input: ElastiCacheApiInput): Map<string, string> {
  const m = new Map<string, string>();
  const hex = randomBytes(4).toString('hex');
  for (const c of input.calls) {
    const n = c.input[NAME_FIELD[c.kind]];
    if (typeof n !== 'string' || n.includes('${cdkpf:') || m.has(n.toLowerCase())) continue;
    m.set(n.toLowerCase(), n === nameToken(c.logicalId) ? `cdkpf-${c.logicalId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 14)}-${hex}` : rerandomize(n));
  }
  for (const a of input.accountState) if (!m.has(a.userGroup.toLowerCase())) m.set(a.userGroup.toLowerCase(), rerandomize(a.userGroup));
  return m;
}

/** 名前を置き換えない項目（ユーザー名・パスワード・アクセス文字列は名前と同じ綴りでも名前ではない）。 */
const NOT_NAMES = new Set(['UserName', 'Passwords', 'AccessString', 'AuthToken', 'Description', 'ReplicationGroupDescription', 'CacheSubnetGroupDescription', 'Engine']);

/** トークンと名前を実際の値に置き換える。名前は文字列の値がまるごと一致したときだけ替える。 */
export function replaceTokens<T>(v: T, refs: Record<string, string>, arns: Record<string, string>, names: Map<string, string>): T {
  const walk = (x: unknown, key?: string): unknown => {
    if (Array.isArray(x)) return x.map((y) => walk(y, key));
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y, k)]));
    if (typeof x !== 'string') return x;
    const named = key !== undefined && NOT_NAMES.has(key) ? undefined : names.get(x.toLowerCase());
    if (named !== undefined) return named;
    return x.replace(TOKEN_RE, (m, kind: string, id: string) => {
      const r = kind === 'arn' ? arns[id] : refs[id];
      if (r === undefined) throw new MapperError(`unresolved ${m}`);
      return names.get(r.toLowerCase()) ?? r;
    });
  };
  return walk(v) as T;
}

// ---------------------------------------------------------------- round trip

type Getter = (got: any) => unknown;
const same = (k: string): Getter => (g) => g?.[k];
const ECHO: Readonly<Record<Kind, Readonly<Record<string, Getter>>>> = {
  rg: {
    ...Object.fromEntries(['ReplicationGroupId', 'CacheNodeType', 'SnapshotRetentionLimit', 'SnapshotWindow', 'TransitEncryptionEnabled', 'AtRestEncryptionEnabled',
      'KmsKeyId', 'UserGroupIds', 'NetworkType', 'IpDiscovery', 'ClusterMode', 'Engine', 'AutoMinorVersionUpgrade'].map((k) => [k, same(k)])),
    ReplicationGroupDescription: same('Description'),
    AutomaticFailoverEnabled: (g) => (g?.AutomaticFailover === undefined ? undefined : g.AutomaticFailover === 'enabled' || g.AutomaticFailover === 'enabling'),
    MultiAZEnabled: (g) => (g?.MultiAZ === undefined ? undefined : g.MultiAZ === 'enabled'),
    DataTieringEnabled: (g) => (g?.DataTiering === undefined ? undefined : g.DataTiering === 'enabled'),
    NumNodeGroups: (g) => g?.NodeGroups?.length,
  },
  cc: {
    ...Object.fromEntries(['CacheClusterId', 'CacheNodeType', 'Engine', 'NumCacheNodes', 'PreferredMaintenanceWindow', 'SnapshotRetentionLimit', 'SnapshotWindow',
      'TransitEncryptionEnabled', 'NetworkType', 'IpDiscovery', 'CacheSubnetGroupName', 'AutoMinorVersionUpgrade'].map((k) => [k, same(k)])),
    CacheParameterGroupName: (g) => g?.CacheParameterGroup?.CacheParameterGroupName,
  },
  slc: {
    ...Object.fromEntries(['ServerlessCacheName', 'Engine', 'MajorEngineVersion', 'CacheUsageLimits', 'SnapshotRetentionLimit', 'DailySnapshotTime', 'UserGroupId',
      'SubnetIds', 'SecurityGroupIds', 'NetworkType', 'ConnectionType'].map((k) => [k, same(k)])),
  },
  pg: { CacheParameterGroupName: same('CacheParameterGroupName'), CacheParameterGroupFamily: same('CacheParameterGroupFamily'), Description: same('Description') },
  sng: { CacheSubnetGroupName: same('CacheSubnetGroupName'), CacheSubnetGroupDescription: same('CacheSubnetGroupDescription'), SubnetIds: (g) => g?.Subnets?.map((s: any) => s.SubnetIdentifier) },
  // AccessString は正規化されて返る（`off` -> `off -@all`）ので比べない
  user: { UserId: same('UserId'), UserName: same('UserName'), Engine: same('Engine') },
  ug: { UserGroupId: same('UserGroupId'), Engine: same('Engine'), UserIds: same('UserIds') },
};
/** 大文字小文字を無視して比べる項目（ElastiCache は識別子を小文字にして返す）。 */
const CASELESS = new Set(['UserId', 'UserGroupId', 'UserIds', 'ReplicationGroupId', 'CacheClusterId', 'CacheParameterGroupName', 'CacheSubnetGroupName', 'ServerlessCacheName', 'PreferredMaintenanceWindow',
  'Engine', 'CacheParameterGroupFamily']);
/** 順序を問わない（集合として返る）項目。 */
const UNORDERED = new Set(['SubnetIds', 'SecurityGroupIds', 'UserIds', 'UserGroupIds']);

function sameValue(k: string, sent: unknown, got: unknown): boolean {
  const c = (x: unknown) => JSON.stringify(canonicalJson(x));
  if (CASELESS.has(k) && typeof sent === 'string' && typeof got === 'string') return sent.toLowerCase() === got.toLowerCase();
  // 空の説明は空白 1 文字で返る（エミュレータ 1.0.1111、2026-12-11）
  if (/Description$/.test(k) && typeof sent === 'string' && typeof got === 'string' && sent.trim() === '' && got.trim() === '') return true;
  const low = (x: unknown) => (CASELESS.has(k) && typeof x === 'string' ? x.toLowerCase() : x);
  if (UNORDERED.has(k) && Array.isArray(sent) && Array.isArray(got)) return c([...sent].map(low).map(c).sort()) === c([...got].map(low).map(c).sort());
  if (isObj(sent) && isObj(got)) return Object.entries(sent).every(([kk, x]) => sameValue(kk, x, got[kk]));
  if (Array.isArray(sent) && Array.isArray(got)) return sent.length === got.length && sent.every((x, i) => sameValue(k, x, got[i]));
  return c(sent) === c(got);
}

/** 送った入力のうち、Describe が違う値で返した（または返さなかった）項目。 */
export function roundTrip(kind: Kind, input: Record<string, unknown>, got: any, at = ''): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(input)) {
    const read = ECHO[kind][k];
    if (read === undefined) continue;
    if (Array.isArray(v) && v.length === 0) continue;
    const g = read(got);
    if (g === undefined) out.push(`${at}${k}: missing in Describe response`);
    else if (!sameValue(k, v, g)) out.push(`${at}${k}: submitted ${JSON.stringify(v)} != returned ${JSON.stringify(g)}`);
  }
  return out;
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly ec: ElastiCacheClient; readonly ec2: EC2Client }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { ec: new ElastiCacheClient(clientConfig(conn)), ec2: new EC2Client(clientConfig(conn)) };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const arnOf = (kind: Kind, name: string) => `arn:aws:elasticache:${REGION}:${EMULATOR_ACCOUNT}:${ARN_KIND[kind]}:${name}`;
const notFound = (e: any) => /NotFound/.test(String(e?.name ?? e?.Code ?? ''));

async function describe(c: ElastiCacheClient, kind: Kind, name: string): Promise<any> {
  switch (kind) {
    case 'rg': return (await c.send(new DescribeReplicationGroupsCommand({ ReplicationGroupId: name }))).ReplicationGroups?.[0];
    case 'cc': return (await c.send(new DescribeCacheClustersCommand({ CacheClusterId: name }))).CacheClusters?.[0];
    case 'slc': return (await c.send(new DescribeServerlessCachesCommand({ ServerlessCacheName: name }))).ServerlessCaches?.[0];
    case 'pg': return (await c.send(new DescribeCacheParameterGroupsCommand({ CacheParameterGroupName: name }))).CacheParameterGroups?.[0];
    case 'sng': return (await c.send(new DescribeCacheSubnetGroupsCommand({ CacheSubnetGroupName: name }))).CacheSubnetGroups?.[0];
    case 'user': return (await c.send(new DescribeUsersCommand({ UserId: name }))).Users?.[0];
    default: return (await c.send(new DescribeUserGroupsCommand({ UserGroupId: name }))).UserGroups?.[0];
  }
}

const statusOf = (kind: Kind, got: any): string | undefined => {
  const s = kind === 'cc' ? got?.CacheClusterStatus : got?.Status;
  return typeof s === 'string' ? s.toLowerCase() : undefined;
};
const SETTLES = new Set<Kind>(['rg', 'cc', 'slc', 'user', 'ug']);
const TRANSITIONAL = new Set(['creating', 'modifying', 'snapshotting', 'rebooting cache cluster nodes', 'rebooting', 'deleting']);

/** available / active（またはそれ以外の終わりの状態）になるまで待つ。CloudFormation は待つ。 */
async function settle(c: ElastiCacheClient, kind: Kind, name: string): Promise<{ status?: string; got?: any }> {
  for (let i = 0; i < 300; i++) {
    const got = await describe(c, kind, name);
    const status = statusOf(kind, got);
    if (status === undefined || !TRANSITIONAL.has(status)) return { status, got };
    await sleep(200);
  }
  return { status: 'creating' };
}

/** 消して、消えるまで待つ（残すとエミュレータの上限と、参照する側の削除の失敗で後の変異体が偽の疑いになる）。 */
async function remove(c: ElastiCacheClient, kind: Kind, name: string): Promise<void> {
  if (SETTLES.has(kind)) await settle(c, kind, name).catch(() => undefined);
  const del = async () => {
    switch (kind) {
      case 'rg': return c.send(new DeleteReplicationGroupCommand({ ReplicationGroupId: name }));
      case 'cc': return c.send(new DeleteCacheClusterCommand({ CacheClusterId: name }));
      case 'slc': return c.send(new DeleteServerlessCacheCommand({ ServerlessCacheName: name }));
      case 'pg': return c.send(new DeleteCacheParameterGroupCommand({ CacheParameterGroupName: name }));
      case 'sng': return c.send(new DeleteCacheSubnetGroupCommand({ CacheSubnetGroupName: name }));
      case 'user': return c.send(new DeleteUserCommand({ UserId: name }));
      default: return c.send(new DeleteUserGroupCommand({ UserGroupId: name }));
    }
  };
  for (let i = 0; ; i++) {
    try {
      await del();
      break;
    } catch (e) {
      if (notFound(e)) return;
      if (i >= 50) throw e;
      await sleep(200);
    }
  }
  for (let i = 0; i < 300; i++) {
    try {
      await describe(c, kind, name);
    } catch (e) {
      if (notFound(e)) return;
    }
    await sleep(200);
  }
}

async function create(c: ElastiCacheClient, kind: Kind, input: Record<string, unknown>): Promise<void> {
  switch (kind) {
    case 'rg': await c.send(new CreateReplicationGroupCommand(input as any)); return;
    case 'cc': await c.send(new CreateCacheClusterCommand(input as any)); return;
    case 'slc': await c.send(new CreateServerlessCacheCommand(input as any)); return;
    case 'pg': await c.send(new CreateCacheParameterGroupCommand(input as any)); return;
    case 'sng': await c.send(new CreateCacheSubnetGroupCommand(input as any)); return;
    case 'user': await c.send(new CreateUserCommand(input as any)); return;
    default: await c.send(new CreateUserGroupCommand(input as any));
  }
}

async function afterCall(c: ElastiCacheClient, kind: Kind, name: string, x: Record<string, unknown>): Promise<void> {
  switch (kind) {
    case 'pg': await c.send(new ModifyCacheParameterGroupCommand({ CacheParameterGroupName: name, ...x } as any)); return;
    case 'rg': await c.send(new ModifyReplicationGroupCommand({ ReplicationGroupId: name, ...x } as any)); return;
    default: throw new Error(`no follow-up call for ${kind}`);
  }
}

/** パラメータの往復（DescribeCacheParameters の Source=user）。 */
async function parameterRoundTrip(c: ElastiCacheClient, name: string, after: Record<string, unknown>[], at: string): Promise<string[]> {
  const sent = after.flatMap((x) => x.ParameterNameValues as { ParameterName: string; ParameterValue: string }[]);
  if (!sent.length) return [];
  const got = (await c.send(new DescribeCacheParametersCommand({ CacheParameterGroupName: name, Source: 'user' }))).Parameters ?? [];
  const byName = new Map(got.map((p) => [p.ParameterName, p.ParameterValue]));
  return sent.filter((p) => byName.get(p.ParameterName) !== p.ParameterValue)
    .map((p) => `${at}Properties.${p.ParameterName}: submitted ${JSON.stringify(p.ParameterValue)} != returned ${JSON.stringify(byName.get(p.ParameterName))}`);
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: ElastiCacheApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { ec, ec2 } = clients(conn);
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/QuotaExceeded|this emulator holds at most/.test(`${se.code} ${se.message}`)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    if (/AlreadyExists/.test(se.code)) return fail(`${stage} (name taken)`, e);
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const names = nameMap(input);
  const refs: Record<string, string> = {};
  const arns: Record<string, string> = {};
  const hex = randomBytes(4).toString('hex');
  try {
    // 前提（EC2）
    for (const p of input.prereqs) {
      let send: Record<string, any>;
      try { send = replaceTokens(p.input, refs, arns, names); } catch (e) { return fail('tokens', e); }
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
          const id = String((await ec2.send(new CreateSecurityGroupCommand({
            GroupName: `cdkpf-${p.logicalId}-${hex}`, Description: send.GroupDescription ?? 'cdkpf', VpcId: send.VpcId,
          }))).GroupId);
          cleanup.push(() => ec2.send(new DeleteSecurityGroupCommand({ GroupId: id })));
          refs[p.logicalId] = id;
        }
      } catch (e) {
        return fail(`prereq ${p.type} ${p.logicalId}`, e);
      }
    }
    for (const a of input.accountState) {
      const name = names.get(a.userGroup.toLowerCase()) ?? a.userGroup;
      try {
        await ec.send(new CreateUserGroupCommand({ UserGroupId: name, Engine: 'redis', UserIds: ['default'] }));
      } catch (e) {
        return fail(`account state user group ${a.userGroup}`, e);
      }
      cleanup.push(() => remove(ec, 'ug', name));
      await settle(ec, 'ug', name).catch(() => undefined);
    }
    const created: { call: ResourceCall; name: string; send: Record<string, unknown>; after: Record<string, unknown>[] }[] = [];
    for (const r of input.calls) {
      let send: Record<string, unknown>;
      let after: Record<string, unknown>[];
      try {
        send = replaceTokens(r.input, refs, arns, names);
        after = r.after ? replaceTokens(r.after, refs, arns, names) : [];
      } catch (e) {
        return fail('tokens', e);
      }
      const name = String(send[NAME_FIELD[r.kind]]);
      try {
        await create(ec, r.kind, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      cleanup.push(() => remove(ec, r.kind, name));
      refs[r.logicalId] = name;
      arns[r.logicalId] = arnOf(r.kind, name);
      if (SETTLES.has(r.kind)) {
        let s: { status?: string; got?: any };
        try {
          s = await settle(ec, r.kind, name);
        } catch (e) {
          return fail('describe', e);
        }
        if (s.status !== 'available' && s.status !== 'active') {
          if (s.status === 'creating') return { outcome: 'inconclusive', stage: 'settle', errorCode: 'creating', errorMessage: 'still creating after 60 s' };
          return { outcome: 'rejected', errorCode: `status:${s.status}`, errorMessage: String(s.status) };
        }
      }
      for (const x of after) {
        try {
          await afterCall(ec, r.kind, name, x);
        } catch (e) {
          return reject(e, `follow-up ${r.kind} ${r.logicalId}`);
        }
        if (r.kind === 'rg') await settle(ec, 'rg', name).catch(() => undefined);
      }
      created.push({ call: r, name, send, after });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        const got = await describe(ec, x.call.kind, x.name);
        mismatches.push(...roundTrip(x.call.kind, x.send, got, `${x.call.logicalId}.`));
        if (x.call.kind === 'pg') mismatches.push(...await parameterRoundTrip(ec, x.name, x.after, `${x.call.logicalId}.`));
      } catch (e) {
        return fail('get', e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

const ecIds = (template: any): string[] => Object.keys(template?.Resources ?? {}).sort().filter((id) => KIND_OF[template.Resources[id]?.Type] !== undefined);

/**
 * 変異の対象にするリソース: pass と fail で同じ論理 ID・同じタイプなのにプロパティが違う最初の ElastiCache リソース、
 * 無ければ論理 ID 順で最初の ElastiCache リソース（ユーザーとユーザーグループならユーザーグループを優先しない）。
 */
export function targetOf(pass: any, fail?: any): string {
  const ids = ecIds(pass);
  if (!ids.length) throw new MapperError('no AWS::ElastiCache resource');
  if (fail) {
    const diff = ids.find((id) => fail.Resources?.[id]?.Type === pass.Resources[id].Type
      && JSON.stringify(fail.Resources[id].Properties ?? {}) !== JSON.stringify(pass.Resources[id].Properties ?? {}));
    if (diff) return diff;
  }
  return ids[0];
}

export function propsOf(template: any, id: string): Record<string, any> {
  const p = template.Resources?.[id]?.Properties;
  return isObj(p) ? p : {};
}

export function withProps(template: any, id: string, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Path = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

function leaves(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 8 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 8) return [];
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
  for (let i = 0; i < at.length - 1; i++) {
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
    o = o[at[i]];
  }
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

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  Engine: ['redis', 'valkey', 'memcached', 'Redis', 'VALKEY'],
  CacheNodeType: ['cache.t4g.micro', 'cache.t3.micro', 'cache.t2.micro', 'cache.m5.large', 'cache.r6g.large', 'cache.r6gd.xlarge', 'cache.r7g.large', 'cache.t1.micro',
    'cache.m1.small', 'cache.c7gn.large', 't4g.micro'],
  AZMode: ['single-az', 'cross-az', 'Cross-AZ'],
  NetworkType: ['ipv4', 'ipv6', 'dual_stack', 'IPV4'],
  IpDiscovery: ['ipv4', 'ipv6', 'IPV6'],
  ClusterMode: ['enabled', 'disabled', 'compatible', 'Enabled'],
  TransitEncryptionMode: ['preferred', 'required', 'Required'],
  ConnectionType: ['public', 'private', 'vpc', 'PUBLIC'],
  MajorEngineVersion: ['7', '8', '9', '6', '1', '10', '7.1'],
  CacheParameterGroupFamily: ['redis7', 'redis6.x', 'redis5.0', 'valkey7', 'valkey8', 'memcached1.6', 'redis2.6', 'redis7.x', 'Redis7'],
  Type: ['password', 'no-password-required', 'iam', 'IAM'],
  EngineVersion: ['7.1', '7.0', '6.2', '6.x', '5.0.6', '8.0', '8.1', '1.6.22', '7.2', '9.9'],
  LogType: ['slow-log', 'engine-log', 'Slow-Log'],
  LogFormat: ['json', 'text', 'JSON'],
  DestinationType: ['cloudwatch-logs', 'kinesis-firehose'],
  Unit: ['GB', 'MB', 'gb'],
};

const WINDOWS: Record<string, string[]> = {
  SnapshotWindow: ['05:00-06:00', '05:00-05:59', '23:30-00:30', '5:00-6:00', '05:00-05:00', '25:00-26:00', '05:00', 'sun:05:00-sun:06:00', ''],
  PreferredMaintenanceWindow: ['sun:05:00-sun:06:00', 'sun:05:00-sun:05:59', 'sat:23:30-sun:00:30', 'Sun:05:00-Sun:06:00', 'xyz:05:00-sun:06:00', '05:00-06:00', ''],
  DailySnapshotTime: ['04:00', '4:00', '24:00', '04:30', '04:00-05:00', ''],
};

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    const enums = ENUMS[key];
    if (typeof v === 'number' && !enums) for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v) && !enums) for (const n of numberSamples(Number(v))) yield ['number', setAt(base, at, String(n))];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const windows = WINDOWS[key];
    if (windows) for (const w of windows) if (w !== v) yield ['window', setAt(base, at, w)];
    if (typeof v === 'string' && v !== '' && !enums && !windows) yield ['empty-string', setAt(base, at, '')];
  }
}

function* gDuplicates(base: P): Gen {
  for (const [at, v] of nodes(base)) {
    if (!Array.isArray(v) || !v.length) continue;
    yield ['duplication', setAt(base, at, [...v, v[0]])];
  }
}

/** fail テンプレートとの差を 1 か所ずつ pass に持ち込む。 */
function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

const NAMES = ['a'.repeat(40), 'a'.repeat(41), 'a'.repeat(50), 'a'.repeat(51), 'a'.repeat(120), 'a--b', 'a-', '1a', 'a b', 'a_b', 'A-B9', 'default', ''];
const NAME_KEYS = ['ReplicationGroupId', 'ClusterName', 'CacheSubnetGroupName', 'ServerlessCacheName', 'UserId', 'UserGroupId'];
const SECRETS = ['a'.repeat(15), 'a'.repeat(16), 'a'.repeat(128), 'a'.repeat(129), 'cdkpfBench@pass1234', 'cdkpfBench/pass1234', 'cdkpfBench"pass1234', 'cdkpfBench pass1234',
  'cdkpfBench%pass1234'];
const ACCESS_STRINGS = ['on ~* +@all', 'off', 'on ~* +@bogus', 'on ~* +@all >pass1234567890123', 'on ~* &* +@all', 'on ~* +@all resetpass', 'on ~* +@all nopass',
  'on ~* +@all reset', 'on ~* -@all +get', 'on %R~* +@read', 'on', ''];
const USER_NAMES = ['default', 'a', 'a'.repeat(120), 'a'.repeat(121), 'a b', 'a-b', '1a', ''];

/** 名前・トークン・パスワード・アクセス文字列の文字種と長さの両側。 */
function* gNames(base: P): Gen {
  for (const k of NAME_KEYS) if (k in base && !intrinsic(base[k])) for (const n of NAMES) yield ['name', { ...clone(base), [k]: n }];
  if ('AuthToken' in base) for (const n of SECRETS) yield ['auth-token', { ...clone(base), AuthToken: n }];
  if (Array.isArray(base.Passwords)) for (const n of SECRETS) yield ['password', { ...clone(base), Passwords: [n] }];
  if ('AccessString' in base) for (const n of ACCESS_STRINGS) if (n !== base.AccessString) yield ['access-string', { ...clone(base), AccessString: n }];
  if ('UserName' in base) for (const n of USER_NAMES) if (n !== base.UserName) yield ['user-name', { ...clone(base), UserName: n }];
}

/** 項目を足す（pass に無いものを、よくある値で）。 */
const ADDITIONS: Readonly<Record<Kind, Readonly<Record<string, unknown>>>> = {
  rg: {
    Port: 1150, MultiAZEnabled: true, SnapshotRetentionLimit: 1, SnapshotWindow: '05:00-06:00', TransitEncryptionEnabled: true, AtRestEncryptionEnabled: true,
    DataTieringEnabled: true, ClusterMode: 'enabled', NetworkType: 'dual_stack', IpDiscovery: 'ipv6', TransitEncryptionMode: 'preferred',
    AuthToken: 'cdkpfBenchPw1234567', EngineVersion: '7.1', PreferredMaintenanceWindow: 'sun:05:00-sun:06:00', NumCacheClusters: 3, NumNodeGroups: 2,
    ReplicasPerNodeGroup: 1, PreferredCacheClusterAZs: ['us-east-1a'], AutoMinorVersionUpgrade: true, AutomaticFailoverEnabled: false,
    KmsKeyId: `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`, SnapshotName: 'cdkpf-snap', PrimaryClusterId: 'cdkpf-primary',
    GlobalReplicationGroupId: 'ldgnf-cdkpf-global',
  },
  cc: {
    Port: 1150, AZMode: 'cross-az', PreferredAvailabilityZones: ['us-east-1a', 'us-east-1b'], PreferredAvailabilityZone: 'us-east-1a', SnapshotRetentionLimit: 1,
    SnapshotWindow: '05:00-06:00', TransitEncryptionEnabled: true, NetworkType: 'dual_stack', IpDiscovery: 'ipv6', EngineVersion: '7.1', AutoMinorVersionUpgrade: true,
    PreferredMaintenanceWindow: 'sun:05:00-sun:06:00', SnapshotName: 'cdkpf-snap',
  },
  slc: {
    MajorEngineVersion: '7', CacheUsageLimits: { DataStorage: { Maximum: 10, Unit: 'GB' }, ECPUPerSecond: { Maximum: 5000 } }, SnapshotRetentionLimit: 1,
    DailySnapshotTime: '04:00', Description: 'cdkpf', ConnectionType: 'public', NetworkType: 'dual_stack',
    KmsKeyId: `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`, SnapshotArnsToRestore: ['arn:aws:elasticache:us-east-1:000000000000:serverlesscachesnapshot:x'],
  },
  pg: { Properties: { 'maxmemory-policy': 'allkeys-lru' } },
  sng: {},
  user: { AuthenticationMode: { Type: 'iam' }, Passwords: ['cdkpfBenchPw1234567'], NoPasswordRequired: true },
  ug: {},
};

function* gAdditions(kind: Kind, base: P): Gen {
  for (const [k, v] of Object.entries(ADDITIONS[kind])) if (!(k in base)) yield ['added', { ...clone(base), [k]: clone(v) }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [
  {
    id: 'cluster-mode-failover-off',
    why: 'CreateReplicationGroup refuses a cluster-mode-enabled group with AutomaticFailoverEnabled false, but CloudFormation deploys the same template (its handler turns failover on)',
    evidence: '2026-12-11 us-east-1: CreateReplicationGroup NumNodeGroups 2, ReplicasPerNodeGroup 0, --no-automatic-failover-enabled, default.redis7.cluster.on -> '
      + 'InvalidParameterValue "Redis with cluster mode enabled cannot be created with auto failover turned off."; a CloudFormation stack with the same group '
      + '(AutomaticFailoverEnabled: false, a parameter group with cluster-enabled yes) -> CREATE_COMPLETE',
    matches: (apiInput, emu) => emu.outcome === 'rejected'
      && /AutomaticFailoverEnabled must be enabled for a cluster mode enabled|cluster mode enabled cannot be created with auto failover/.test(emu.errorMessage ?? '')
      && ((apiInput as ElastiCacheApiInput)?.calls ?? []).some((c) => c.kind === 'rg' && c.input.AutomaticFailoverEnabled === false),
  },
];

// ---------------------------------------------------------------- family

export const elasticache: ApiFamily = {
  name: 'elasticache',
  resourceTypes: [RG, CC, SLC, PG, SNG, USER, UG],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-elasticache-')).sort(),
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
    const kind = KIND_OF[pass.Resources[id].Type];
    const base = clone(propsOf(pass, id));
    if (fail.Resources?.[id]?.Type === pass.Resources[id].Type) {
      for (const [k, p] of gFromFail(base, propsOf(fail, id))) yield [k, withProps(pass, id, p)];
    }
    for (const g of GENERIC) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
    for (const [k, p] of gAdditions(kind, base)) yield [k, withProps(pass, id, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of ecIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(ecIds(template).map((id) => [id, propsOf(template, id)])),
};
