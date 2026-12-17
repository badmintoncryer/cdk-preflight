/**
 * emulator-sweep の Amazon Neptune ファミリー（DB クラスター・DB インスタンス・パラメータグループ・サブネットグループ・
 * イベントサブスクリプション・グローバルクラスター）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Neptune リソースを依存の順に API（@aws-sdk/client-neptune）で作る:
 *   AWS::Neptune::DBParameterGroup        -> CreateDBParameterGroup（+ Parameters を 20 個ずつ ModifyDBParameterGroup、
 *                                            ApplyMethod は静的・動的どちらにも通る pending-reboot）、DescribeDBParameterGroups /
 *                                            DescribeDBParameters（Source=user）で往復
 *   AWS::Neptune::DBClusterParameterGroup -> CreateDBClusterParameterGroup（+ ModifyDBClusterParameterGroup）、同じく往復
 *   AWS::Neptune::DBSubnetGroup           -> CreateDBSubnetGroup、DescribeDBSubnetGroups で往復
 *   AWS::Neptune::GlobalCluster           -> CreateGlobalCluster、DescribeGlobalClusters で往復（SourceDBClusterIdentifier が
 *                                            テンプレートのクラスターを指すならクラスターの後）
 *   AWS::Neptune::DBCluster               -> CreateDBCluster（Engine: neptune を足す。available まで待つ）、DescribeDBClusters で往復
 *   AWS::Neptune::DBInstance              -> CreateDBInstance（Engine: neptune を足す。available まで待つ）、DescribeDBInstances で往復
 *   AWS::Neptune::EventSubscription       -> CreateEventSubscription、DescribeEventSubscriptions で往復
 * 待つのは CloudFormation が待つから（creating のあと failed などになれば作成失敗なので拒否と数える）。
 * 名前の項目が無ければ CloudFormation と同じく生成する。書かれた名前は英字と数字を同じ種類の乱数の文字に替えて送る
 * （RDS ファミリーと同じ。長さとほかの文字は残すので書式の検査は効く）。
 *
 * CloudFormation と API の名前の違い（レジストリスキーマ aws-neptune-* と client-neptune 3.1192.0 のモデルを突き合わせたもの、
 * 2026-12-17）: クラスターの DBPort -> Port、IamAuthEnabled -> EnableIAMDatabaseAuthentication、ServerlessScalingConfiguration ->
 * ServerlessV2ScalingConfiguration、パラメータグループの Name -> DB[Cluster]ParameterGroupName、Family -> DBParameterGroupFamily。
 * CloudFormation にしか無い項目（クラスターの DBInstanceParameterGroupName = メジャー版の更新のときだけ使う、
 * インスタンスの AllowMajorVersionUpgrade）は落とす。復元（SnapshotIdentifier、RestoreType ほか）・AssociatedRoles
 * （AddRoleToDBCluster）・インスタンスの DBSnapshotIdentifier は別の API なので MapperError、モデルに無い項目も MapperError。
 *
 * テンプレートのほかのリソース:
 *   AWS::EC2::VPC / Subnet / SecurityGroup -> エミュレータの EC2 に作る（CreateDBSubnetGroup はサブネットが在るかを見る）
 *   AWS::SNS::Topic -> エミュレータの SNS に作る（CreateEventSubscription は在るかを見る）
 *   AWS::KMS::Key -> エミュレータの KMS に接続ごとに 1 つだけ作り、全部をそれに向ける（エミュレータは 500 キーまで）
 *   AWS::IAM::Role -> 形だけ正しい ARN のスタンドイン
 *   それ以外と Condition 付きのリソースは MapperError。
 *
 * 往復: Describe の出力は作成の入力と形が違う（EnableIAMDatabaseAuthentication -> IAMDatabaseAuthenticationEnabled など）。
 * 比べるのは ECHO の表にある項目だけ（Port はエミュレータが実際の待ち受けポートを返すので比べない）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateSecurityGroupCommand, CreateSubnetCommand, CreateVpcCommand, DeleteSecurityGroupCommand, DeleteSubnetCommand, DeleteVpcCommand, EC2Client,
} from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateKeyCommand, KMSClient } from '@aws-sdk/client-kms';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as neptuneSdk from '@aws-sdk/client-neptune';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateDBClusterCommand, CreateDBClusterParameterGroupCommand, CreateDBInstanceCommand, CreateDBParameterGroupCommand, CreateDBSubnetGroupCommand,
  CreateEventSubscriptionCommand, CreateGlobalClusterCommand, DeleteDBClusterCommand, DeleteDBClusterParameterGroupCommand, DeleteDBInstanceCommand,
  DeleteDBParameterGroupCommand, DeleteDBSubnetGroupCommand, DeleteEventSubscriptionCommand, DeleteGlobalClusterCommand,
  DescribeDBClusterParameterGroupsCommand, DescribeDBClusterParametersCommand, DescribeDBClustersCommand, DescribeDBInstancesCommand,
  DescribeDBParameterGroupsCommand, DescribeDBParametersCommand, DescribeDBSubnetGroupsCommand, DescribeEventSubscriptionsCommand,
  DescribeGlobalClustersCommand, ModifyDBClusterCommand, ModifyDBClusterParameterGroupCommand, ModifyDBParameterGroupCommand,
  ModifyGlobalClusterCommand, NeptuneClient, RemoveFromGlobalClusterCommand,
} from '@aws-sdk/client-neptune';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTopicCommand, DeleteTopicCommand, SNSClient } from '@aws-sdk/client-sns';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';
import { arnToken, nameToken, refToken, replaceTokens, rerandomize } from './rds';

export { arnToken, nameToken, refToken };

// ---------------------------------------------------------------- constants

export const CLUSTER = 'AWS::Neptune::DBCluster';
export const INSTANCE = 'AWS::Neptune::DBInstance';
export const PG = 'AWS::Neptune::DBParameterGroup';
export const CPG = 'AWS::Neptune::DBClusterParameterGroup';
export const SNG = 'AWS::Neptune::DBSubnetGroup';
export const ES = 'AWS::Neptune::EventSubscription';
export const GLOBAL = 'AWS::Neptune::GlobalCluster';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const TOPIC = 'AWS::SNS::Topic';
const KEY = 'AWS::KMS::Key';
const ROLE = 'AWS::IAM::Role';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];

export type Kind = 'pg' | 'cpg' | 'sng' | 'global' | 'cluster' | 'instance' | 'globalAfter' | 'es';
/** 作る順（参照される側が先）。globalAfter はテンプレートのクラスターを源にするグローバルクラスター。 */
const KINDS: readonly Kind[] = ['pg', 'cpg', 'sng', 'global', 'cluster', 'instance', 'globalAfter', 'es'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [PG]: 'pg', [CPG]: 'cpg', [SNG]: 'sng', [GLOBAL]: 'global', [CLUSTER]: 'cluster', [INSTANCE]: 'instance', [ES]: 'es',
};
export const NAME_FIELD: Readonly<Record<Kind, string>> = {
  pg: 'DBParameterGroupName', cpg: 'DBClusterParameterGroupName', sng: 'DBSubnetGroupName', global: 'GlobalClusterIdentifier',
  globalAfter: 'GlobalClusterIdentifier', cluster: 'DBClusterIdentifier', instance: 'DBInstanceIdentifier', es: 'SubscriptionName',
};
const ARN_KIND: Readonly<Record<Kind, string>> = {
  pg: 'pg', cpg: 'cluster-pg', sng: 'subgrp', global: 'global-cluster', globalAfter: 'global-cluster', cluster: 'cluster', instance: 'db', es: 'es',
};
const ARN_ATTRS = new Set(['Arn', 'ClusterArn', 'DBClusterArn', 'DBInstanceArn']);

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const TOKEN = '${cdkpf:';

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** 形だけ正しい値のスタンドイン（エミュレータが在るかを見ないもの）。 */
export function standIn(type: string, id: string, attr?: string): string | undefined {
  if (type === ROLE) {
    if (attr === undefined) return `cdkpf-${id}`;
    return attr === 'Arn' ? `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-${id}` : undefined;
  }
  return undefined;
}

function realRef(type: string, id: string, attr?: string): string | undefined {
  const k = KIND_OF[type];
  if (k !== undefined) {
    if (attr === undefined) return refToken(id);
    return ARN_ATTRS.has(attr) ? arnToken(id) : undefined;
  }
  switch (type) {
    case VPC: return attr === undefined || attr === 'VpcId' ? refToken(id) : undefined;
    case SUBNET: return attr === undefined || attr === 'SubnetId' ? refToken(id) : undefined;
    case SG: return attr === undefined || attr === 'GroupId' ? refToken(id) : undefined;
    case TOPIC: return attr === undefined || attr === 'TopicArn' ? refToken(id) : undefined;
    case KEY: return attr === undefined || attr === 'KeyId' || attr === 'Arn' ? refToken(id) : undefined;
    default: return undefined;
  }
}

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
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/** CloudFormation の名前と API の名前が違う項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  CreateDBClusterMessage: { DBPort: 'Port', IamAuthEnabled: 'EnableIAMDatabaseAuthentication', ServerlessScalingConfiguration: 'ServerlessV2ScalingConfiguration' },
  CreateDBParameterGroupMessage: { Name: 'DBParameterGroupName', Family: 'DBParameterGroupFamily' },
  CreateDBClusterParameterGroupMessage: { Name: 'DBClusterParameterGroupName', Family: 'DBParameterGroupFamily' },
};
/** CloudFormation にしか無い項目（更新のふるまいだけを決める）。作成の入力からは落とす。 */
export const CFN_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateDBClusterMessage: ['DBInstanceParameterGroupName'],
  CreateDBInstanceMessage: ['AllowMajorVersionUpgrade'],
};
/** 別の API になる項目。写さずに MapperError にする。 */
const OTHER_API: Readonly<Record<string, readonly string[]>> = {
  CreateDBClusterMessage: ['AssociatedRoles', 'RestoreToTime', 'RestoreType', 'SnapshotIdentifier', 'SourceDBClusterIdentifier', 'UseLatestRestorableTime'],
  CreateDBInstanceMessage: ['DBSnapshotIdentifier'],
};
/** CloudFormation のスキーマに無い（API にだけ在る）項目。API の名前で書かれていても MapperError にする。 */
const API_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateDBClusterMessage: ['Engine', 'CharacterSetName', 'DatabaseName', 'MasterUsername', 'MasterUserPassword', 'OptionGroupName', 'ReplicationSourceIdentifier', 'PreSignedUrl'],
  CreateDBInstanceMessage: ['Engine', 'DBName', 'AllocatedStorage', 'MasterUsername', 'MasterUserPassword', 'DBSecurityGroups', 'VpcSecurityGroupIds', 'BackupRetentionPeriod',
    'PreferredBackupWindow', 'Port', 'MultiAZ', 'EngineVersion', 'LicenseModel', 'Iops', 'OptionGroupName', 'CharacterSetName', 'StorageType', 'TdeCredentialArn',
    'TdeCredentialPassword', 'StorageEncrypted', 'KmsKeyId', 'Domain', 'CopyTagsToSnapshot', 'MonitoringInterval', 'MonitoringRoleArn', 'DomainIAMRoleName',
    'PromotionTier', 'Timezone', 'EnableIAMDatabaseAuthentication', 'EnablePerformanceInsights', 'PerformanceInsightsKMSKeyId', 'EnableCloudwatchLogsExports',
    'DeletionProtection'],
  CreateGlobalClusterMessage: ['DatabaseName'],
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
    const other = OTHER_API[s[2]] ?? [];
    const apiOnly = API_ONLY[s[2]] ?? [];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (drop.includes(k)) continue;
      if (other.includes(k)) throw new MapperError(`${where}.${k}: needs another API than ${s[2].replace(/Message$/, '')}`);
      const api = renames[k] ?? k;
      const i = names.indexOf(api);
      if (i < 0 || apiOnly.includes(k) || (renames[k] === undefined && Object.values(renames).includes(api))) throw new MapperError(`unhandled fields in ${where}: ${k}`);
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

const S = (name: string): any => (neptuneSdk as any)[`${name}$`];

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly input: Record<string, unknown>;
  /** 作成のあとの呼び出し（パラメータ）。 */
  readonly after?: Record<string, unknown>[];
}
export interface Prereq { readonly logicalId: string; readonly type: string; readonly input: Record<string, unknown> }
export interface NeptuneApiInput {
  /** エミュレータの EC2 / SNS / KMS に先に作るもの。 */
  readonly prereqs: Prereq[];
  readonly calls: ResourceCall[];
}

function mapParameters(v: unknown, where: string): Record<string, unknown>[] {
  if (!isObj(v)) throw new MapperError(`${where}: not a map`);
  const params = Object.entries(v).map(([k, x]) => {
    if (typeof x !== 'string' && typeof x !== 'number' && typeof x !== 'boolean') throw new MapperError(`${where}.${k}: not a scalar`);
    return { ParameterName: k, ParameterValue: String(x), ApplyMethod: 'pending-reboot' };
  });
  const out: Record<string, unknown>[] = [];
  for (let i = 0; i < params.length; i += 20) out.push({ Parameters: params.slice(i, i + 20) });
  return out;
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  let kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const raw = props === undefined ? {} : props;
  if (!isObj(raw)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const p = resolveValue(raw, resources, where) as Record<string, any>;
  let input: Record<string, unknown>;
  const after: Record<string, unknown>[] = [];
  switch (kind) {
    case 'pg':
    case 'cpg': {
      const { Parameters, ...rest } = p;
      input = toShape(rest, S(kind === 'pg' ? 'CreateDBParameterGroupMessage' : 'CreateDBClusterParameterGroupMessage'), where) as Record<string, unknown>;
      if (Parameters !== undefined) after.push(...mapParameters(Parameters, `${where}.Parameters`));
      break;
    }
    case 'cluster':
      // CloudFormation のハンドラーは Engine を書かせず neptune で作る
      input = { Engine: 'neptune', ...toShape(p, S('CreateDBClusterMessage'), where) as Record<string, unknown> };
      break;
    case 'instance':
      input = { Engine: 'neptune', ...toShape(p, S('CreateDBInstanceMessage'), where) as Record<string, unknown> };
      break;
    case 'sng': input = toShape(p, S('CreateDBSubnetGroupMessage'), where) as Record<string, unknown>; break;
    case 'global': {
      input = toShape(p, S('CreateGlobalClusterMessage'), where) as Record<string, unknown>;
      if (typeof input.SourceDBClusterIdentifier === 'string' && input.SourceDBClusterIdentifier.includes(TOKEN)) kind = 'globalAfter';
      break;
    }
    default: input = toShape(p, S('CreateEventSubscriptionMessage'), where) as Record<string, unknown>; break;
  }
  const nf = NAME_FIELD[kind];
  if (input[nf] === undefined) input[nf] = nameToken(logicalId);
  return { logicalId, kind, input, ...(after.length ? { after } : {}) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];
const STAND_IN_TYPES = new Set([ROLE]);
/** 前提として作るリソースが受け付ける項目（それ以外は MapperError。Tags とキーの設定は送らない）。 */
const PREREQ_FIELDS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['CidrBlock', 'Tags'],
  [SUBNET]: ['VpcId', 'CidrBlock', 'AvailabilityZone', 'Tags'],
  [SG]: ['GroupDescription', 'GroupName', 'VpcId', 'Tags'],
  [TOPIC]: ['TopicName', 'DisplayName', 'Tags'],
  [KEY]: ['Description', 'PendingWindowInDays', 'EnableKeyRotation', 'KeyPolicy', 'Tags'],
};
const PREREQ_ORDER = [KEY, VPC, SUBNET, SG, TOPIC];

function mapPrereq(type: string, props: unknown, logicalId: string, resources: Record<string, any>): Prereq {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const unknown = Object.keys(p).filter((k) => !PREREQ_FIELDS[type].includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${logicalId}.Properties: ${unknown.sort().join(', ')}`);
  const r = resolveValue(p, resources, `${logicalId}.Properties`) as Record<string, any>;
  const { Tags: _t, ...input } = r;
  return { logicalId, type, input };
}

export function toApiInput(template: any): NeptuneApiInput {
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
  if (!calls.length) throw new MapperError('no AWS::Neptune resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  prereqs.sort((a, b) => PREREQ_ORDER.indexOf(a.type) - PREREQ_ORDER.indexOf(b.type) || a.logicalId.localeCompare(b.logicalId));
  return { prereqs, calls };
}

/** 名前の置き換え表（書かれた名前と生成の名前 -> 送る名前）。小文字の比較で引く。 */
export function nameMap(input: NeptuneApiInput): Map<string, string> {
  const m = new Map<string, string>();
  const hex = randomBytes(4).toString('hex');
  for (const c of input.calls) {
    const n = c.input[NAME_FIELD[c.kind]];
    if (typeof n !== 'string' || n.includes(TOKEN) || m.has(n.toLowerCase())) continue;
    m.set(n.toLowerCase(), n === nameToken(c.logicalId) ? `cdkpf-${c.logicalId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 20)}-${hex}` : rerandomize(n));
  }
  return m;
}

// ---------------------------------------------------------------- round trip

type Getter = (got: any) => unknown;
const same = (k: string): Getter => (g) => g?.[k];
const ECHO: Readonly<Record<Kind, Readonly<Record<string, Getter>>>> = {
  cluster: {
    ...Object.fromEntries(['Engine', 'AvailabilityZones', 'BackupRetentionPeriod', 'PreferredBackupWindow', 'PreferredMaintenanceWindow', 'StorageEncrypted',
      'DeletionProtection', 'CopyTagsToSnapshot', 'ServerlessV2ScalingConfiguration', 'EngineVersion', 'StorageType', 'DBClusterIdentifier'].map((k) => [k, same(k)])),
    EnableIAMDatabaseAuthentication: same('IAMDatabaseAuthenticationEnabled'),
    EnableCloudwatchLogsExports: same('EnabledCloudwatchLogsExports'),
    DBClusterParameterGroupName: same('DBClusterParameterGroup'),
    DBSubnetGroupName: same('DBSubnetGroup'),
  },
  instance: {
    ...Object.fromEntries(['DBInstanceClass', 'Engine', 'AvailabilityZone', 'PreferredMaintenanceWindow', 'AutoMinorVersionUpgrade', 'PubliclyAccessible',
      'DBClusterIdentifier', 'DBInstanceIdentifier'].map((k) => [k, same(k)])),
    DBParameterGroupName: (g) => g?.DBParameterGroups?.[0]?.DBParameterGroupName,
    DBSubnetGroupName: (g) => g?.DBSubnetGroup?.DBSubnetGroupName,
  },
  pg: { DBParameterGroupName: same('DBParameterGroupName'), DBParameterGroupFamily: same('DBParameterGroupFamily'), Description: same('Description') },
  cpg: { DBClusterParameterGroupName: same('DBClusterParameterGroupName'), DBParameterGroupFamily: same('DBParameterGroupFamily'), Description: same('Description') },
  sng: { DBSubnetGroupName: same('DBSubnetGroupName'), DBSubnetGroupDescription: same('DBSubnetGroupDescription'), SubnetIds: (g) => g?.Subnets?.map((s: any) => s.SubnetIdentifier) },
  global: { GlobalClusterIdentifier: same('GlobalClusterIdentifier'), Engine: same('Engine'), EngineVersion: same('EngineVersion'), DeletionProtection: same('DeletionProtection'), StorageEncrypted: same('StorageEncrypted') },
  globalAfter: { GlobalClusterIdentifier: same('GlobalClusterIdentifier'), Engine: same('Engine'), DeletionProtection: same('DeletionProtection') },
  es: { SnsTopicArn: same('SnsTopicArn'), SourceType: same('SourceType'), EventCategories: (g) => g?.EventCategoriesList, SourceIds: (g) => g?.SourceIdsList, Enabled: same('Enabled') },
};
const CASELESS = new Set(['DBInstanceIdentifier', 'DBClusterIdentifier', 'DBParameterGroupName', 'DBClusterParameterGroupName', 'DBSubnetGroupName',
  'GlobalClusterIdentifier', 'PreferredMaintenanceWindow', 'PreferredBackupWindow', 'DBParameterGroupFamily']);
const UNORDERED = new Set(['AvailabilityZones', 'EnableCloudwatchLogsExports', 'SubnetIds', 'EventCategories', 'SourceIds']);

function sameValue(k: string, sent: unknown, got: unknown): boolean {
  const c = (x: unknown) => JSON.stringify(canonicalJson(x));
  if (CASELESS.has(k) && typeof sent === 'string' && typeof got === 'string') return sent.toLowerCase() === got.toLowerCase();
  if (UNORDERED.has(k) && Array.isArray(sent) && Array.isArray(got)) return c([...sent].map(c).sort()) === c([...got].map(c).sort());
  if (isObj(sent) && isObj(got)) return Object.entries(sent).every(([kk, x]) => sameValue(kk, x, got[kk]));
  return c(sent) === c(got);
}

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

interface Clients { readonly neptune: NeptuneClient; readonly ec2: EC2Client; readonly sns: SNSClient; readonly kms: KMSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { neptune: new NeptuneClient(clientConfig(conn)), ec2: new EC2Client(clientConfig(conn)), sns: new SNSClient(clientConfig(conn)), kms: new KMSClient(clientConfig(conn)) };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}
/** KMS キーは接続ごとに 1 つ（エミュレータは削除待ちを含めて 500 キーまで）。 */
const keyCache = new WeakMap<EmulatorConnection, Promise<string>>();
function sharedKey(conn: EmulatorConnection): Promise<string> {
  let k = keyCache.get(conn);
  if (!k) {
    k = clients(conn).kms.send(new CreateKeyCommand({ Description: 'cdkpf neptune sweep' })).then((r) => String(r.KeyMetadata?.Arn));
    k.catch(() => keyCache.delete(conn));
    keyCache.set(conn, k);
  }
  return k;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const arnOf = (kind: Kind, name: string) => (kind === 'global' || kind === 'globalAfter'
  ? `arn:aws:rds::${EMULATOR_ACCOUNT}:global-cluster:${name}`
  : `arn:aws:rds:${REGION}:${EMULATOR_ACCOUNT}:${ARN_KIND[kind]}:${name}`);
const notFound = (e: any) => /NotFound/.test(String(e?.name ?? e?.Code ?? ''));

async function describe(c: NeptuneClient, kind: Kind, name: string): Promise<any> {
  switch (kind) {
    case 'instance': return (await c.send(new DescribeDBInstancesCommand({ DBInstanceIdentifier: name }))).DBInstances?.[0];
    case 'cluster': return (await c.send(new DescribeDBClustersCommand({ DBClusterIdentifier: name }))).DBClusters?.[0];
    case 'pg': return (await c.send(new DescribeDBParameterGroupsCommand({ DBParameterGroupName: name }))).DBParameterGroups?.[0];
    case 'cpg': return (await c.send(new DescribeDBClusterParameterGroupsCommand({ DBClusterParameterGroupName: name }))).DBClusterParameterGroups?.[0];
    case 'sng': return (await c.send(new DescribeDBSubnetGroupsCommand({ DBSubnetGroupName: name }))).DBSubnetGroups?.[0];
    case 'global':
    case 'globalAfter': return (await c.send(new DescribeGlobalClustersCommand({ GlobalClusterIdentifier: name }))).GlobalClusters?.[0];
    default: return (await c.send(new DescribeEventSubscriptionsCommand({ SubscriptionName: name }))).EventSubscriptionsList?.[0];
  }
}

const statusOf = (kind: Kind, got: any): string | undefined => (kind === 'instance' ? got?.DBInstanceStatus : got?.Status);
const SETTLES = new Set<Kind>(['instance', 'cluster', 'global', 'globalAfter']);
const TRANSITIONAL = new Set(['creating', 'backing-up', 'modifying', 'rebooting', 'renaming', 'upgrading', 'starting', 'configuring-log-exports',
  'configuring-iam-database-auth', 'resetting-master-credentials']);

async function settle(c: NeptuneClient, kind: Kind, name: string): Promise<{ status?: string; got?: any }> {
  for (let i = 0; i < 300; i++) {
    const got = await describe(c, kind, name);
    const status = statusOf(kind, got);
    if (status === undefined || !TRANSITIONAL.has(status)) return { status, got };
    await sleep(200);
  }
  return { status: 'creating' };
}

async function remove(c: NeptuneClient, kind: Kind, name: string, input: Record<string, unknown>): Promise<void> {
  if (SETTLES.has(kind)) await settle(c, kind, name).catch(() => undefined);
  if (input.DeletionProtection === true) {
    if (kind === 'cluster') await c.send(new ModifyDBClusterCommand({ DBClusterIdentifier: name, DeletionProtection: false, ApplyImmediately: true })).catch(() => undefined);
    if (kind === 'global' || kind === 'globalAfter') await c.send(new ModifyGlobalClusterCommand({ GlobalClusterIdentifier: name, DeletionProtection: false })).catch(() => undefined);
    await settle(c, kind, name).catch(() => undefined);
  }
  if (kind === 'cluster' && typeof input.GlobalClusterIdentifier === 'string') {
    await c.send(new RemoveFromGlobalClusterCommand({ GlobalClusterIdentifier: input.GlobalClusterIdentifier, DbClusterIdentifier: arnOf('cluster', name) })).catch(() => undefined);
    await settle(c, kind, name).catch(() => undefined);
  }
  if (kind === 'globalAfter' && typeof input.SourceDBClusterIdentifier === 'string') {
    await c.send(new RemoveFromGlobalClusterCommand({ GlobalClusterIdentifier: name, DbClusterIdentifier: input.SourceDBClusterIdentifier })).catch(() => undefined);
  }
  const del = async () => {
    switch (kind) {
      case 'instance': return c.send(new DeleteDBInstanceCommand({ DBInstanceIdentifier: name, SkipFinalSnapshot: true }));
      case 'cluster': return c.send(new DeleteDBClusterCommand({ DBClusterIdentifier: name, SkipFinalSnapshot: true }));
      case 'pg': return c.send(new DeleteDBParameterGroupCommand({ DBParameterGroupName: name }));
      case 'cpg': return c.send(new DeleteDBClusterParameterGroupCommand({ DBClusterParameterGroupName: name }));
      case 'sng': return c.send(new DeleteDBSubnetGroupCommand({ DBSubnetGroupName: name }));
      case 'global':
      case 'globalAfter': return c.send(new DeleteGlobalClusterCommand({ GlobalClusterIdentifier: name }));
      default: return c.send(new DeleteEventSubscriptionCommand({ SubscriptionName: name }));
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
      const got = await describe(c, kind, name);
      if (got === undefined) return;
    } catch (e) {
      if (notFound(e)) return;
    }
    await sleep(200);
  }
}

async function create(c: NeptuneClient, kind: Kind, input: Record<string, unknown>): Promise<void> {
  switch (kind) {
    case 'pg': await c.send(new CreateDBParameterGroupCommand(input as any)); return;
    case 'cpg': await c.send(new CreateDBClusterParameterGroupCommand(input as any)); return;
    case 'sng': await c.send(new CreateDBSubnetGroupCommand(input as any)); return;
    case 'cluster': await c.send(new CreateDBClusterCommand(input as any)); return;
    case 'instance': await c.send(new CreateDBInstanceCommand(input as any)); return;
    case 'global':
    case 'globalAfter': await c.send(new CreateGlobalClusterCommand(input as any)); return;
    default: await c.send(new CreateEventSubscriptionCommand(input as any));
  }
}

async function afterCall(c: NeptuneClient, kind: Kind, name: string, x: Record<string, unknown>): Promise<void> {
  if (kind === 'pg') await c.send(new ModifyDBParameterGroupCommand({ DBParameterGroupName: name, ...x } as any));
  else if (kind === 'cpg') await c.send(new ModifyDBClusterParameterGroupCommand({ DBClusterParameterGroupName: name, ...x } as any));
  else throw new Error(`no follow-up call for ${kind}`);
}

async function parameterRoundTrip(c: NeptuneClient, kind: 'pg' | 'cpg', name: string, after: Record<string, unknown>[], at: string): Promise<string[]> {
  const sent = after.flatMap((x) => x.Parameters as { ParameterName: string; ParameterValue: string }[]);
  if (!sent.length) return [];
  const got = kind === 'pg'
    ? (await c.send(new DescribeDBParametersCommand({ DBParameterGroupName: name, Source: 'user' }))).Parameters ?? []
    : (await c.send(new DescribeDBClusterParametersCommand({ DBClusterParameterGroupName: name, Source: 'user' }))).Parameters ?? [];
  const byName = new Map(got.map((p) => [p.ParameterName, p.ParameterValue]));
  return sent.filter((p) => byName.get(p.ParameterName) !== p.ParameterValue)
    .map((p) => `${at}Parameters.${p.ParameterName}: submitted ${JSON.stringify(p.ParameterValue)} != returned ${JSON.stringify(byName.get(p.ParameterName))}`);
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: NeptuneApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { neptune, ec2, sns } = clients(conn);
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
        if (p.type === KEY) {
          refs[p.logicalId] = await sharedKey(conn);
        } else if (p.type === VPC) {
          const id = String((await ec2.send(new CreateVpcCommand({ CidrBlock: send.CidrBlock }))).Vpc?.VpcId);
          cleanup.push(() => ec2.send(new DeleteVpcCommand({ VpcId: id })));
          refs[p.logicalId] = id;
        } else if (p.type === SUBNET) {
          const id = String((await ec2.send(new CreateSubnetCommand({ VpcId: send.VpcId, CidrBlock: send.CidrBlock, AvailabilityZone: send.AvailabilityZone }))).Subnet?.SubnetId);
          cleanup.push(() => ec2.send(new DeleteSubnetCommand({ SubnetId: id })));
          refs[p.logicalId] = id;
        } else if (p.type === SG) {
          const id = String((await ec2.send(new CreateSecurityGroupCommand({
            GroupName: `cdkpf-${p.logicalId}-${hex}`, Description: send.GroupDescription ?? 'cdkpf', VpcId: send.VpcId,
          }))).GroupId);
          cleanup.push(() => ec2.send(new DeleteSecurityGroupCommand({ GroupId: id })));
          refs[p.logicalId] = id;
        } else {
          const arn = String((await sns.send(new CreateTopicCommand({ Name: `cdkpf-${p.logicalId}-${hex}` }))).TopicArn);
          cleanup.push(() => sns.send(new DeleteTopicCommand({ TopicArn: arn })));
          refs[p.logicalId] = arn;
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
      const name = String(send[NAME_FIELD[r.kind]]);
      try {
        await create(neptune, r.kind, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      cleanup.push(() => remove(neptune, r.kind, name, send));
      refs[r.logicalId] = name;
      arns[r.logicalId] = arnOf(r.kind, name);
      if (SETTLES.has(r.kind)) {
        let s: { status?: string; got?: any };
        try {
          s = await settle(neptune, r.kind, name);
        } catch (e) {
          return fail('describe', e);
        }
        if (s.status !== 'available' && s.status !== 'active' && s.status !== undefined) {
          if (s.status === 'creating') return { outcome: 'inconclusive', stage: 'settle', errorCode: 'creating', errorMessage: 'still creating after 60 s' };
          return { outcome: 'rejected', errorCode: `status:${s.status}`, errorMessage: String(s.status) };
        }
      }
      for (const x of after) {
        try {
          await afterCall(neptune, r.kind, name, x);
        } catch (e) {
          return reject(e, `follow-up ${r.kind} ${r.logicalId}`);
        }
      }
      created.push({ call: r, name, send, after });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        const got = await describe(neptune, x.call.kind, x.name);
        mismatches.push(...roundTrip(x.call.kind, x.send, got, `${x.call.logicalId}.`));
        if (x.call.kind === 'pg' || x.call.kind === 'cpg') mismatches.push(...await parameterRoundTrip(neptune, x.call.kind, x.name, x.after, `${x.call.logicalId}.`));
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

const neptuneIds = (template: any): string[] => Object.keys(template?.Resources ?? {}).sort().filter((id) => KIND_OF[template.Resources[id]?.Type] !== undefined);

/** 変異の対象: pass と fail で同じ論理 ID・同じタイプなのにプロパティが違う最初の Neptune リソース、無ければ最初の Neptune リソース。 */
export function targetOf(pass: any, fail?: any): string {
  const ids = neptuneIds(pass);
  if (!ids.length) throw new MapperError('no AWS::Neptune resource');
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

const AZ_VALUES = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f', 'us-west-2a', 'use1-az1', 'US-EAST-1A'];
/** 葉の値の代表（キー名ごと）。 */
const ENUMS: Record<string, unknown[]> = {
  DBInstanceClass: ['db.t4g.medium', 'db.t3.medium', 'db.r6g.large', 'db.r5.large', 'db.r6i.large', 'db.x2g.large', 'db.serverless', 'db.t3.micro', 'db.m5.large', 'r6g.large', 'db.r8g.large'],
  Family: ['neptune1', 'neptune1.2', 'neptune1.3', 'neptune1.4', 'Neptune1.3', 'neptune2'],
  EngineVersion: ['1.2.1.0', '1.3.4.0', '1.4.5.0', '1.4.8.0', '1.1.0.0', '1.3', '1.4.99.0', '1.0.1.0'],
  Engine: ['neptune', 'Neptune', 'aurora-mysql'],
  StorageType: ['standard', 'iopt1', 'gp3', 'Standard'],
  NetworkType: ['IPV4', 'DUAL', 'ipv4'],
  EnableCloudwatchLogsExports: ['audit', 'slowquery', 'error', 'Audit'],
  SourceType: ['db-instance', 'db-cluster', 'db-parameter-group', 'db-security-group', 'db-snapshot', 'db-cluster-snapshot', 'DB-INSTANCE'],
  EventCategories: ['availability', 'backup', 'configuration change', 'creation', 'deletion', 'failover', 'failure', 'maintenance', 'notification', 'recovery', 'low storage'],
  AvailabilityZone: AZ_VALUES,
  AvailabilityZones: AZ_VALUES,
  MinCapacity: [0.5, 1, 1.25, 2.5, 128, 128.5, 0],
  MaxCapacity: [0.5, 1, 2.5, 128, 128.5, 256, 0],
  BackupRetentionPeriod: [0, 1, 35, 36],
  DBPort: [1149, 1150, 8182, 65535, 65536],
};
const WINDOWS: Record<string, string[]> = {
  PreferredBackupWindow: ['03:00-03:30', '03:00-03:29', '23:45-00:15', '03:00-04:00', '3:00-4:00', '03:00-03:00', '25:00-26:00', '03:00', '0300-0330', 'sun:03:00-sun:04:00', ''],
  PreferredMaintenanceWindow: ['sun:05:00-sun:05:30', 'sun:05:00-sun:05:29', 'sat:23:45-sun:00:15', 'sun:03:00-sun:04:00', 'Sun:05:00-Sun:06:00', 'xyz:05:00-sun:06:00', '05:00-06:00', ''],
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
    if (typeof v === 'number') for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v)) for (const n of numberSamples(Number(v))) yield ['number', setAt(base, at, String(n))];
    const enums = ENUMS[key];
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
function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

const NAMES = ['a'.repeat(63), 'a'.repeat(64), 'a'.repeat(255), 'a'.repeat(256), 'a--b', 'a-', '1a', 'a b', 'a_b', 'A-B9', 'default', 'テスト用', ''];
const NAME_KEYS = ['DBClusterIdentifier', 'DBInstanceIdentifier', 'Name', 'DBSubnetGroupName', 'SubscriptionName', 'GlobalClusterIdentifier'];
function* gNames(base: P): Gen {
  for (const k of NAME_KEYS) if (k in base && !intrinsic(base[k])) for (const n of NAMES) yield ['name', { ...clone(base), [k]: n }];
}

/** 項目を足す（pass に無いものを、よくある値で）。 */
const ADDITIONS: Readonly<Record<Kind, Readonly<Record<string, unknown>>>> = {
  cluster: {
    BackupRetentionPeriod: 7, PreferredBackupWindow: '03:00-03:30', PreferredMaintenanceWindow: 'sun:05:00-sun:05:30', DBPort: 8182, IamAuthEnabled: true,
    StorageEncrypted: true, DeletionProtection: true, CopyTagsToSnapshot: true, EnableCloudwatchLogsExports: ['audit'],
    ServerlessScalingConfiguration: { MinCapacity: 1, MaxCapacity: 2.5 }, EngineVersion: '1.4.5.0', StorageType: 'iopt1',
    AvailabilityZones: ['us-east-1a', 'us-east-1b'], NetworkType: 'DUAL', Tags: [{ Key: 'k', Value: 'v' }],
  },
  instance: { AvailabilityZone: 'us-east-1a', AutoMinorVersionUpgrade: true, PreferredMaintenanceWindow: 'sun:05:00-sun:05:30', PubliclyAccessible: true },
  pg: {}, cpg: {}, sng: {},
  global: { DeletionProtection: true, StorageEncrypted: true, EngineVersion: '1.4.5.0' },
  globalAfter: {},
  es: { Enabled: false, SourceType: 'db-instance', EventCategories: ['failover'], SourceIds: ['cdkpf-x'] },
};
function* gAdditions(kind: Kind, base: P): Gen {
  for (const [k, v] of Object.entries(ADDITIONS[kind])) if (!(k in base)) yield ['added', { ...clone(base), [k]: clone(v) }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const neptune: ApiFamily = {
  name: 'neptune',
  resourceTypes: [CLUSTER, INSTANCE, PG, CPG, SNG, ES, GLOBAL],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-neptune-')).sort(),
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
    for (const id of neptuneIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(neptuneIds(template).map((id) => [id, propsOf(template, id)])),
};
