/**
 * emulator-sweep の Amazon MemoryDB ファミリー（クラスター・パラメータグループ・サブネットグループ・ユーザー・ACL・
 * マルチリージョンクラスター）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの MemoryDB リソースを依存の順に API（@aws-sdk/client-memorydb）で作る:
 *   AWS::MemoryDB::User               -> CreateUser（active まで待つ）、DescribeUsers で往復
 *   AWS::MemoryDB::ACL                -> CreateACL（active まで待つ）、DescribeACLs で往復
 *   AWS::MemoryDB::ParameterGroup     -> CreateParameterGroup（+ Parameters を 20 個ずつ UpdateParameterGroup）、
 *                                        DescribeParameterGroups / DescribeParameters で往復
 *   AWS::MemoryDB::SubnetGroup        -> CreateSubnetGroup、DescribeSubnetGroups で往復
 *   AWS::MemoryDB::MultiRegionCluster -> CreateMultiRegionCluster（エミュレータ 1.0.1111 は NotImplemented なので結果は
 *                                        emulator-501 の inconclusive）
 *   AWS::MemoryDB::Cluster            -> CreateCluster（available まで待つ）、DescribeClusters で往復
 * 待つのは CloudFormation が待つから（creating のあと別の状態で止まれば作成失敗なので拒否と数える）。
 *
 * CloudFormation のレジストリスキーマ（aws-memorydb-*.json）と SDK のモデル（client-memorydb 3.1192.0）を 2026-12-17 に
 * 突き合わせた。名前の違いは無い。違うのは次だけ:
 *   - クラスターの DataTiering は CloudFormation では "true" / "false" の文字列、API では真偽値（型で写す）。
 *   - CloudFormation にしか無い項目（削除・更新のふるまいだけを決めるもの）は落とす: クラスターの FinalSnapshotName、
 *     マルチリージョンクラスターの UpdateStrategy。
 *   - パラメータグループの Parameters（JSON の写像）は作成の入力に無いので、作成のあと UpdateParameterGroup で送る。
 *   - 読み取り専用の項目（ARN、Status、ClusterEndpoint、ParameterGroupStatus、SupportedNetworkTypes ほか）と、作成の入力に
 *     無い SnsTopicStatus は MapperError。モデルに無い項目も MapperError。
 * 書かれた名前は英字と数字を同じ種類の乱数の文字に替えて送る（ElastiCache ファミリーと同じ。長さとほかの文字は残すので
 * 書式の検査はそのまま効く。`default` の綴りは残す）。テンプレートの外にある既定の ACL（open-access）とパラメータグループ
 * （default.memorydb-*）は名前の表に入らないのでそのまま送る。
 *
 * テンプレートのほかのリソース:
 *   AWS::EC2::VPC / Subnet / SecurityGroup -> エミュレータの EC2 に本当に作る
 *   AWS::KMS::Key / AWS::SNS::Topic -> 形だけ正しい値のスタンドイン
 *   それ以外と Condition 付きのリソースは MapperError。
 */
import { createHash, randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency / bundledDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateSecurityGroupCommand, CreateSubnetCommand, CreateVpcCommand, DeleteSecurityGroupCommand, DeleteSubnetCommand, DeleteVpcCommand, EC2Client,
} from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as mdbSdk from '@aws-sdk/client-memorydb';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateACLCommand, CreateClusterCommand, CreateMultiRegionClusterCommand, CreateParameterGroupCommand, CreateSubnetGroupCommand, CreateUserCommand,
  DeleteACLCommand, DeleteClusterCommand, DeleteMultiRegionClusterCommand, DeleteParameterGroupCommand, DeleteSubnetGroupCommand, DeleteUserCommand,
  DescribeACLsCommand, DescribeClustersCommand, DescribeMultiRegionClustersCommand, DescribeParameterGroupsCommand, DescribeParametersCommand,
  DescribeSubnetGroupsCommand, DescribeUsersCommand, MemoryDBClient, UpdateParameterGroupCommand,
} from '@aws-sdk/client-memorydb';
import { rerandomize } from './elasticache';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';

// ---------------------------------------------------------------- constants

export const CLUSTER = 'AWS::MemoryDB::Cluster';
export const PG = 'AWS::MemoryDB::ParameterGroup';
export const SNG = 'AWS::MemoryDB::SubnetGroup';
export const USER = 'AWS::MemoryDB::User';
export const ACL = 'AWS::MemoryDB::ACL';
export const MRC = 'AWS::MemoryDB::MultiRegionCluster';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const KEY = 'AWS::KMS::Key';
const TOPIC = 'AWS::SNS::Topic';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];

/** 作る順（参照される側が先）。 */
export type Kind = 'user' | 'acl' | 'pg' | 'sng' | 'mrc' | 'cluster';
const KINDS: readonly Kind[] = ['user', 'acl', 'pg', 'sng', 'mrc', 'cluster'];
export const KIND_OF: Readonly<Record<string, Kind>> = { [USER]: 'user', [ACL]: 'acl', [PG]: 'pg', [SNG]: 'sng', [MRC]: 'mrc', [CLUSTER]: 'cluster' };
/** 種類ごとの名前の項目（作成の入力）。 */
export const NAME_FIELD: Readonly<Record<Kind, string>> = {
  user: 'UserName', acl: 'ACLName', pg: 'ParameterGroupName', sng: 'SubnetGroupName', mrc: 'MultiRegionClusterNameSuffix', cluster: 'ClusterName',
};
/** MemoryDB の ARN の資源の種類（GetAtt Arn 用）。 */
const ARN_KIND: Readonly<Record<Kind, string>> = { user: 'user', acl: 'acl', pg: 'parametergroup', sng: 'subnetgroup', mrc: 'multiregioncluster', cluster: 'cluster' };
/** GetAtt で読める ARN の綴り（User と ACL は Arn、ほかは ARN）。 */
const ARN_ATTR: Readonly<Record<Kind, string>> = { user: 'Arn', acl: 'Arn', pg: 'ARN', sng: 'ARN', mrc: 'ARN', cluster: 'ARN' };
const STRUCT: Readonly<Record<Kind, string>> = {
  user: 'CreateUserRequest', acl: 'CreateACLRequest', pg: 'CreateParameterGroupRequest', sng: 'CreateSubnetGroupRequest',
  mrc: 'CreateMultiRegionClusterRequest', cluster: 'CreateClusterRequest',
};
/** CloudFormation にしか無い項目（削除・更新のふるまいだけを決めるもの）。落とす。 */
export const CFN_ONLY: Readonly<Record<Kind, readonly string[]>> = {
  cluster: ['FinalSnapshotName'], mrc: ['UpdateStrategy'], user: [], acl: [], pg: [], sng: [],
};

/** 呼び出しのときに本物の値に替えるトークン（API 入力の重複排除・JSONL にはトークンのまま残る）。 */
export const refToken = (id: string) => `\${cdkpf:ref:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(ref|arn):([^}]+)\}/g;
/** マルチリージョンクラスターの名前（サフィックス）が無いときの生成の名前。 */
export const nameToken = (id: string) => `cdkpf-${id.toLowerCase().replace(/[^a-z0-9]/g, '')}-gen`;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);

/** 形だけ正しい値のスタンドイン（エミュレータが在るかを見ないもの）。 */
export function standIn(type: string, id: string, attr?: string): string | undefined {
  const h = hexOf(id, 32);
  const uuid = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  switch (type) {
    case KEY:
      if (attr === undefined || attr === 'KeyId') return uuid;
      return attr === 'Arn' ? `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/${uuid}` : undefined;
    case TOPIC:
      return attr === undefined || attr === 'TopicArn' ? `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:cdkpf-${id}` : undefined;
    default: return undefined;
  }
}

/** エミュレータに本当に作るもの（MemoryDB のリソースと EC2 の前提）の Ref / GetAtt。 */
function realRef(type: string, id: string, attr?: string): string | undefined {
  const k = KIND_OF[type];
  if (k !== undefined) {
    if (attr === undefined || (k === 'mrc' && attr === 'MultiRegionClusterName')) return refToken(id);
    return attr === ARN_ATTR[k] ? arnToken(id) : undefined;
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

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && (typeof x[0] === 'function' || typeof x[0] === 'number') && isObj(x[1])) return deref(x[0]);
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string, drop: readonly string[] = []): unknown {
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
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (drop.includes(k)) continue;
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

const S = (name: string): any => (mdbSdk as any)[`${name}$`];

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** 作成の入力。 */
  readonly input: Record<string, unknown>;
  /** 作成のあとの呼び出し（パラメータグループの UpdateParameterGroup）。 */
  readonly after?: Record<string, unknown>[];
}

export interface Prereq { readonly logicalId: string; readonly type: string; readonly input: Record<string, unknown> }

export interface MemoryDbApiInput {
  /** エミュレータの EC2 に先に作るもの（VPC、サブネット、セキュリティグループの順）。 */
  readonly prereqs: Prereq[];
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

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const raw = props === undefined ? {} : props;
  if (!isObj(raw)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const p = resolveValue(raw, resources, where) as Record<string, any>;
  const after: Record<string, unknown>[] = [];
  let input: Record<string, unknown>;
  if (kind === 'pg') {
    const { Parameters, ...rest } = p;
    input = toShape(rest, S(STRUCT.pg), where) as Record<string, unknown>;
    if (Parameters !== undefined) after.push(...mapParameters(Parameters, `${where}.Parameters`));
  } else {
    input = toShape(p, S(STRUCT[kind]), where, CFN_ONLY[kind]) as Record<string, unknown>;
  }
  // マルチリージョンクラスターの名前（サフィックス）は CloudFormation が生成する。ほかの名前は CloudFormation でも必須
  if (kind === 'mrc' && input.MultiRegionClusterNameSuffix === undefined) input.MultiRegionClusterNameSuffix = nameToken(logicalId);
  return { logicalId, kind, input, ...(after.length ? { after } : {}) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'UpdatePolicy', 'Condition'];
const STAND_IN_TYPES = new Set([KEY, TOPIC]);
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

export function toApiInput(template: any): MemoryDbApiInput {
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
  if (!calls.length) throw new MapperError('no AWS::MemoryDB resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  prereqs.sort((a, b) => PREREQ_ORDER.indexOf(a.type) - PREREQ_ORDER.indexOf(b.type) || a.logicalId.localeCompare(b.logicalId));
  return { prereqs, calls };
}

// ---------------------------------------------------------------- names

/** 名前の置き換え表（書かれた名前と生成の名前 -> 送る名前）。小文字の比較で引く。 */
export function nameMap(input: MemoryDbApiInput): Map<string, string> {
  const m = new Map<string, string>();
  const hex = randomBytes(4).toString('hex');
  for (const c of input.calls) {
    const n = c.input[NAME_FIELD[c.kind]];
    if (typeof n !== 'string' || n.includes('${cdkpf:') || m.has(n.toLowerCase())) continue;
    m.set(n.toLowerCase(), n === nameToken(c.logicalId) ? `cdkpf-${c.logicalId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 14)}-${hex}` : rerandomize(n));
  }
  return m;
}

/** 名前を置き換えない項目（パスワード・アクセス文字列・説明は名前と同じ綴りでも名前ではない）。 */
const NOT_NAMES = new Set(['Passwords', 'AccessString', 'Description', 'Engine', 'Type', 'NodeType', 'Family']);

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
  cluster: {
    ...Object.fromEntries(['NodeType', 'ACLName', 'ParameterGroupName', 'Description', 'SubnetGroupName', 'MaintenanceWindow', 'SnapshotWindow', 'SnapshotRetentionLimit',
      'TLSEnabled', 'KmsKeyId', 'SnsTopicArn', 'Engine', 'EngineVersion', 'AutoMinorVersionUpgrade', 'NetworkType', 'IpDiscovery'].map((k) => [k, same(k)])),
    ClusterName: same('Name'),
    NumShards: same('NumberOfShards'),
    Port: (g) => g?.ClusterEndpoint?.Port,
    DataTiering: (g) => (g?.DataTiering === undefined ? undefined : g.DataTiering === 'true'),
    SecurityGroupIds: (g) => g?.SecurityGroups?.map((s: any) => s.SecurityGroupId),
  },
  pg: { ParameterGroupName: same('Name'), Family: same('Family'), Description: same('Description') },
  sng: { SubnetGroupName: same('Name'), Description: same('Description'), SubnetIds: (g) => g?.Subnets?.map((s: any) => s.Identifier) },
  // AccessString は正規化されて返る（`on ~* +@all` -> `on ~* resetchannels +@all`）ので比べない
  user: { UserName: same('Name'), AuthenticationType: (g) => g?.Authentication?.Type },
  acl: { ACLName: same('Name'), UserNames: same('UserNames') },
  mrc: { NodeType: same('NodeType'), Engine: same('Engine'), NumShards: same('NumberOfShards') },
};
const CASELESS = new Set(['ClusterName', 'ACLName', 'UserName', 'ParameterGroupName', 'SubnetGroupName', 'Engine', 'UserNames', 'MaintenanceWindow']);
const UNORDERED = new Set(['SubnetIds', 'SecurityGroupIds', 'UserNames']);

function sameValue(k: string, sent: unknown, got: unknown): boolean {
  const c = (x: unknown) => JSON.stringify(canonicalJson(x));
  if (CASELESS.has(k) && typeof sent === 'string' && typeof got === 'string') return sent.toLowerCase() === got.toLowerCase();
  // 空の説明は空白 1 文字で返る（エミュレータ 1.0.1111、2026-12-17）
  if (k === 'Description' && typeof sent === 'string' && typeof got === 'string' && sent.trim() === '' && got.trim() === '') return true;
  const low = (x: unknown) => (CASELESS.has(k) && typeof x === 'string' ? x.toLowerCase() : x);
  if (UNORDERED.has(k) && Array.isArray(sent) && Array.isArray(got)) return c([...sent].map(low).map(c).sort()) === c([...got].map(low).map(c).sort());
  return c(sent) === c(got);
}

/** 送った入力のうち、Describe が違う値で返した（または返さなかった）項目。 */
export function roundTrip(kind: Kind, input: Record<string, unknown>, got: any, at = ''): string[] {
  const out: string[] = [];
  const sent: Record<string, unknown> = { ...input };
  if (kind === 'user') sent.AuthenticationType = (input.AuthenticationMode as any)?.Type;
  for (const [k, v] of Object.entries(sent)) {
    const read = ECHO[kind][k];
    if (read === undefined || v === undefined) continue;
    if (Array.isArray(v) && v.length === 0) continue;
    const g = read(got);
    if (g === undefined) out.push(`${at}${k}: missing in Describe response`);
    else if (!sameValue(k, v, g)) out.push(`${at}${k}: submitted ${JSON.stringify(v)} != returned ${JSON.stringify(g)}`);
  }
  return out;
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly mdb: MemoryDBClient; readonly ec2: EC2Client }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { mdb: new MemoryDBClient(clientConfig(conn)), ec2: new EC2Client(clientConfig(conn)) };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const arnOf = (kind: Kind, name: string) => `arn:aws:memorydb:${REGION}:${EMULATOR_ACCOUNT}:${ARN_KIND[kind]}/${name}`;
const notFound = (e: any) => /NotFound/.test(String(e?.name ?? e?.Code ?? ''));

async function describe(c: MemoryDBClient, kind: Kind, name: string): Promise<any> {
  switch (kind) {
    case 'cluster': return (await c.send(new DescribeClustersCommand({ ClusterName: name }))).Clusters?.[0];
    case 'pg': return (await c.send(new DescribeParameterGroupsCommand({ ParameterGroupName: name }))).ParameterGroups?.[0];
    case 'sng': return (await c.send(new DescribeSubnetGroupsCommand({ SubnetGroupName: name }))).SubnetGroups?.[0];
    case 'user': return (await c.send(new DescribeUsersCommand({ UserName: name }))).Users?.[0];
    case 'acl': return (await c.send(new DescribeACLsCommand({ ACLName: name }))).ACLs?.[0];
    default: return (await c.send(new DescribeMultiRegionClustersCommand({ MultiRegionClusterName: name }))).MultiRegionClusters?.[0];
  }
}

const SETTLES = new Set<Kind>(['cluster', 'user', 'acl', 'mrc']);
const TRANSITIONAL = new Set(['creating', 'modifying', 'updating', 'snapshotting', 'deleting']);

/** available / active（またはそれ以外の終わりの状態）になるまで待つ。CloudFormation は待つ。 */
async function settle(c: MemoryDBClient, kind: Kind, name: string): Promise<{ status?: string; got?: any }> {
  for (let i = 0; i < 300; i++) {
    const got = await describe(c, kind, name);
    const status = typeof got?.Status === 'string' ? got.Status.toLowerCase() : undefined;
    if (status === undefined || !TRANSITIONAL.has(status)) return { status, got };
    await sleep(200);
  }
  return { status: 'creating' };
}

/** 消して、消えるまで待つ（残すと参照する側の削除の失敗とエミュレータの上限で後の変異体が偽の疑いになる）。 */
async function remove(c: MemoryDBClient, kind: Kind, name: string): Promise<void> {
  if (SETTLES.has(kind)) await settle(c, kind, name).catch(() => undefined);
  const del = async () => {
    switch (kind) {
      case 'cluster': return c.send(new DeleteClusterCommand({ ClusterName: name }));
      case 'pg': return c.send(new DeleteParameterGroupCommand({ ParameterGroupName: name }));
      case 'sng': return c.send(new DeleteSubnetGroupCommand({ SubnetGroupName: name }));
      case 'user': return c.send(new DeleteUserCommand({ UserName: name }));
      case 'acl': return c.send(new DeleteACLCommand({ ACLName: name }));
      default: return c.send(new DeleteMultiRegionClusterCommand({ MultiRegionClusterName: name }));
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

/** 作って、Describe で引く名前を返す（マルチリージョンクラスターはサービスが付けた名前）。 */
async function create(c: MemoryDBClient, kind: Kind, input: Record<string, unknown>): Promise<string> {
  switch (kind) {
    case 'cluster': await c.send(new CreateClusterCommand(input as any)); break;
    case 'pg': await c.send(new CreateParameterGroupCommand(input as any)); break;
    case 'sng': await c.send(new CreateSubnetGroupCommand(input as any)); break;
    case 'user': await c.send(new CreateUserCommand(input as any)); break;
    case 'acl': await c.send(new CreateACLCommand(input as any)); break;
    default: return String((await c.send(new CreateMultiRegionClusterCommand(input as any))).MultiRegionCluster?.MultiRegionClusterName);
  }
  return String(input[NAME_FIELD[kind]]);
}

/** パラメータの往復（DescribeParameters）。 */
async function parameterRoundTrip(c: MemoryDBClient, name: string, after: Record<string, unknown>[], at: string): Promise<string[]> {
  const sent = after.flatMap((x) => x.ParameterNameValues as { ParameterName: string; ParameterValue: string }[]);
  if (!sent.length) return [];
  const got = (await c.send(new DescribeParametersCommand({ ParameterGroupName: name, MaxResults: 100 }))).Parameters ?? [];
  const byName = new Map(got.map((p) => [p.Name, p.Value]));
  return sent.filter((p) => byName.get(p.ParameterName) !== p.ParameterValue)
    .map((p) => `${at}Parameters.${p.ParameterName}: submitted ${JSON.stringify(p.ParameterValue)} != returned ${JSON.stringify(byName.get(p.ParameterName))}`);
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: MemoryDbApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { mdb, ec2 } = clients(conn);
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
      let name: string;
      try {
        name = await create(mdb, r.kind, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      cleanup.push(() => remove(mdb, r.kind, name));
      refs[r.logicalId] = name;
      arns[r.logicalId] = arnOf(r.kind, name);
      if (SETTLES.has(r.kind)) {
        let s: { status?: string; got?: any };
        try {
          s = await settle(mdb, r.kind, name);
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
          await mdb.send(new UpdateParameterGroupCommand({ ParameterGroupName: name, ...x } as any));
        } catch (e) {
          return reject(e, `follow-up ${r.kind} ${r.logicalId}`);
        }
      }
      created.push({ call: r, name, send, after });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        const got = await describe(mdb, x.call.kind, x.name);
        mismatches.push(...roundTrip(x.call.kind, x.send, got, `${x.call.logicalId}.`));
        if (x.call.kind === 'pg') mismatches.push(...await parameterRoundTrip(mdb, x.name, x.after, `${x.call.logicalId}.`));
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

const mdbIds = (template: any): string[] => Object.keys(template?.Resources ?? {}).sort().filter((id) => KIND_OF[template.Resources[id]?.Type] !== undefined);

/**
 * 変異の対象にするリソース: pass と fail で同じ論理 ID・同じタイプなのにプロパティが違う最初の MemoryDB リソース、
 * 無ければ論理 ID 順で最初の MemoryDB リソース。
 */
export function targetOf(pass: any, fail?: any): string {
  const ids = mdbIds(pass);
  if (!ids.length) throw new MapperError('no AWS::MemoryDB resource');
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
  Engine: ['redis', 'valkey', 'Redis', 'VALKEY', 'memcached'],
  NodeType: ['db.t4g.small', 'db.t4g.medium', 'db.r6g.large', 'db.r6gd.xlarge', 'db.r7g.large', 'db.m7g.large', 'db.t4g.micro', 'db.r6gd.large', 'cache.t4g.small',
    't4g.small'],
  EngineVersion: ['7.1', '7.0', '6.2', '7.2', '7.3', '6.x', '8.0', '9.9'],
  NetworkType: ['ipv4', 'ipv6', 'dual_stack', 'IPV4'],
  IpDiscovery: ['ipv4', 'ipv6', 'IPV6'],
  DataTiering: ['true', 'false', 'TRUE', 'yes'],
  Family: ['memorydb_redis7', 'memorydb_redis6', 'memorydb_valkey7', 'memorydb_redis8', 'redis7', 'memorydb_valkey8'],
  Type: ['password', 'iam', 'no-password', 'no-password-required', 'IAM'],
};

const WINDOWS: Record<string, string[]> = {
  SnapshotWindow: ['05:00-06:00', '05:00-05:59', '23:30-00:30', '5:00-6:00', '05:00-05:00', '25:00-26:00', '05:00', 'sun:05:00-sun:06:00', ''],
  MaintenanceWindow: ['sun:05:00-sun:06:00', 'sun:05:00-sun:05:59', 'sat:23:30-sun:00:30', 'Sun:05:00-Sun:06:00', 'xyz:05:00-sun:06:00', '05:00-06:00',
    'sun:05:00-mon:06:00', ''],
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

const NAMES = ['a'.repeat(40), 'a'.repeat(41), 'a'.repeat(50), 'a'.repeat(51), 'a'.repeat(255), 'a'.repeat(256), 'a--b', 'a-', '1a', 'a b', 'a_b', 'A-B9', 'default', ''];
const NAME_KEYS = ['ClusterName', 'ACLName', 'ParameterGroupName', 'SubnetGroupName'];
const SECRETS = ['a'.repeat(15), 'a'.repeat(16), 'a'.repeat(128), 'a'.repeat(129), 'cdkpfBench@pass1234', 'cdkpfBench/pass1234', 'cdkpfBench"pass1234', 'cdkpfBench pass1234',
  'cdkpfBench%pass1234'];
const ACCESS_STRINGS = ['on ~* +@all', 'off', 'on ~* +@bogus', 'on ~* +@all >pass1234567890123', 'on ~* &* +@all', 'on ~* +@all resetpass', 'on ~* +@all nopass',
  'on ~* +@all reset', 'on ~* -@all +get', 'on %R~* +@read', 'on', ''];
const USER_NAMES = ['default', 'a', 'a'.repeat(40), 'a'.repeat(41), 'a'.repeat(120), 'a b', 'a-b', 'a--b', 'a-', '1a', 'A', ''];

/** 名前・パスワード・アクセス文字列の文字種と長さの両側。 */
function* gNames(base: P): Gen {
  for (const k of NAME_KEYS) if (k in base && !intrinsic(base[k])) for (const n of NAMES) yield ['name', { ...clone(base), [k]: n }];
  const pw = base.AuthenticationMode?.Passwords;
  if (Array.isArray(pw)) for (const n of SECRETS) yield ['password', { ...clone(base), AuthenticationMode: { ...clone(base.AuthenticationMode), Passwords: [n] } }];
  if (Array.isArray(pw)) yield ['password', { ...clone(base), AuthenticationMode: { ...clone(base.AuthenticationMode), Passwords: [pw[0], pw[0], pw[0]] } }];
  if ('AccessString' in base) for (const n of ACCESS_STRINGS) if (n !== base.AccessString) yield ['access-string', { ...clone(base), AccessString: n }];
  if ('UserName' in base) for (const n of USER_NAMES) if (n !== base.UserName) yield ['user-name', { ...clone(base), UserName: n }];
}

/** 項目を足す（pass に無いものを、よくある値で）。 */
const ADDITIONS: Readonly<Record<Kind, Readonly<Record<string, unknown>>>> = {
  cluster: {
    Port: 1150, SnapshotRetentionLimit: 1, SnapshotWindow: '05:00-06:00', MaintenanceWindow: 'sun:07:00-sun:08:00', TLSEnabled: false, DataTiering: 'true',
    Engine: 'valkey', EngineVersion: '7.2', Description: 'cdkpf', NetworkType: 'dual_stack', IpDiscovery: 'ipv6', AutoMinorVersionUpgrade: false,
    ParameterGroupName: 'default.memorydb-redis7', NumShards: 2, NumReplicasPerShard: 1,
    KmsKeyId: `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`, SnapshotName: 'cdkpf-snap',
    SnsTopicArn: `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:cdkpf-topic`, MultiRegionClusterName: 'virxk-cdkpf-mrc',
  },
  user: {},
  acl: { UserNames: ['default'] },
  pg: { Description: 'cdkpf', Parameters: { 'maxmemory-policy': 'allkeys-lru' } },
  sng: { Description: 'cdkpf' },
  mrc: { Description: 'cdkpf', NumShards: 2, TLSEnabled: true },
};

function* gAdditions(kind: Kind, base: P): Gen {
  for (const [k, v] of Object.entries(ADDITIONS[kind])) if (!(k in base)) yield ['added', { ...clone(base), [k]: clone(v) }];
  if (kind === 'user' && isObj(base.AuthenticationMode) && base.AuthenticationMode.Type === 'password') {
    yield ['added', { ...clone(base), AuthenticationMode: { Type: 'iam' } }];
    yield ['added', { ...clone(base), AuthenticationMode: { Type: 'iam', Passwords: clone(base.AuthenticationMode.Passwords ?? []) } }];
  }
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const memorydb: ApiFamily = {
  name: 'memorydb',
  resourceTypes: [CLUSTER, PG, SNG, USER, ACL, MRC],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-memorydb-')).sort(),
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
    for (const id of mdbIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(mdbIds(template).map((id) => [id, propsOf(template, id)])),
};
