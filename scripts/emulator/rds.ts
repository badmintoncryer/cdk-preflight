/**
 * emulator-sweep の RDS ファミリー（DB インスタンス・DB クラスター・パラメータグループ・オプショングループ・
 * サブネットグループ・シャードグループ・RDS Proxy・イベントサブスクリプション）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの RDS リソースを依存の順に API で作る:
 *   AWS::RDS::DBParameterGroup        -> CreateDBParameterGroup（+ Parameters を 20 個ずつ ModifyDBParameterGroup、
 *                                        ApplyMethod は静的・動的どちらにも通る pending-reboot）、DescribeDBParameterGroups /
 *                                        DescribeDBParameters（Source=user）で往復
 *   AWS::RDS::DBClusterParameterGroup -> CreateDBClusterParameterGroup（+ ModifyDBClusterParameterGroup）、同じく往復
 *   AWS::RDS::OptionGroup             -> CreateOptionGroup（+ OptionConfigurations を ModifyOptionGroup の OptionsToInclude）、
 *                                        DescribeOptionGroups で往復
 *   AWS::RDS::DBSubnetGroup           -> CreateDBSubnetGroup、DescribeDBSubnetGroups で往復
 *   AWS::RDS::DBCluster               -> CreateDBCluster（available まで待つ）、DescribeDBClusters で往復
 *   AWS::RDS::DBInstance              -> CreateDBInstance（available まで待つ）、DescribeDBInstances で往復
 *   AWS::RDS::DBShardGroup            -> CreateDBShardGroup、DescribeDBShardGroups で往復
 *   AWS::RDS::DBProxy                 -> CreateDBProxy（available まで待つ）、DescribeDBProxies で往復
 *   AWS::RDS::DBProxyTargetGroup      -> ModifyDBProxyTargetGroup（ConnectionPoolConfigurationInfo -> ConnectionPoolConfig）
 *                                        + RegisterDBProxyTargets、DescribeDBProxyTargetGroups で往復
 *   AWS::RDS::EventSubscription       -> CreateEventSubscription、DescribeEventSubscriptions で往復
 * 待つのは CloudFormation が待つから（creating のあと failed / incompatible-* になれば作成失敗なので拒否と数える）。
 * 名前の項目（DBInstanceIdentifier ほか）が無ければ CloudFormation と同じく生成する。書かれた名前は、英字と数字を
 * 同じ種類の乱数の文字に替えて送る（長さとほかの文字は残すので名前の書式の検査はそのまま効く。`default` の綴りは
 * 予約名の検査のために残す）。別のプロセスが同じエミュレータで並べて sweep しても名前が衝突しない。
 *
 * テンプレートのほかのリソース:
 *   AWS::EC2::VPC / Subnet / SecurityGroup -> エミュレータの EC2 に本当に作る（CreateDBSubnetGroup はサブネットが
 *     在るかを見る: 存在しない ID は `Some input subnets in :[...] are invalid.`、2026-12-10 に実測）
 *   AWS::SNS::Topic -> エミュレータの SNS に作る（CreateEventSubscription は在るかを見る: `SNSTopicArnNotFound`、実測）
 *   AWS::IAM::Role / AWS::SecretsManager::Secret -> 形だけ正しい ARN のスタンドイン（エミュレータ 1.0.1111 の
 *     CreateDBInstance の MonitoringRoleArn も CreateDBProxy の RoleArn / SecretArn も在るかを見ない。実測）
 *   それ以外（Lambda、カスタムリソースなど）と Condition 付きのリソースは MapperError。
 * テンプレートの外（アカウントの状態）にある DB クラスターを DBShardGroup が名指ししていれば、その名前で最小の
 * Limitless クラスター（aurora-postgresql 16.4-limitless、エミュレータが持つ唯一の Limitless 版）を先に作る。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-rds の Create*Message$ スキーマ）をたどって写す。RDS の API は
 * CloudFormation と同じ PascalCase の名前で、違うのは RENAMES だけ（CloudFormation のレジストリスキーマと SDK のモデルを
 * 機械的に突き合わせて見つけたもの、2026-12-10、client-rds 3.1188.0）。MasterUserSecret.KmsKeyId は
 * MasterUserSecretKmsKeyId に、DBParameterGroup の Parameters と OptionGroup の OptionConfigurations は作成のあとの
 * Modify の呼び出しにする。CloudFormation にしか無い項目（更新・削除のふるまいだけを決めるもの: CFN_ONLY）は落とす。
 * 復元・リードレプリカ（スナップショット、ソース、時刻の指定）は別の API なので MapperError、モデルに無い項目も MapperError。
 *
 * 往復: Describe の出力は作成の入力と形が違う（Tags -> TagList、EnableIAMDatabaseAuthentication ->
 * IAMDatabaseAuthenticationEnabled、パラメータグループ名 -> DBParameterGroups[] など）。比べるのは ECHO の表にある項目
 * だけで、表に無い項目（パスワード、Endpoint に出る Port、ドメイン、ARN に変わる KMS キーなど）は比べない。
 * エミュレータ 1.0.1111 の DescribeDBClusters は Port に実際の待ち受けポート（乱数）を返し、StorageType: aurora を
 * 返さない（2026-12-10 に実測）ので、クラスターの Port と StorageType も比べない。
 * 識別子と時間帯の文字列は RDS が小文字にして返すので、大文字小文字を無視して比べる。
 */
import { createHash, randomBytes, randomInt } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency / bundledDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateSecurityGroupCommand, CreateSubnetCommand, CreateVpcCommand, DeleteSecurityGroupCommand, DeleteSubnetCommand, DeleteVpcCommand, EC2Client,
} from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as rdsSdk from '@aws-sdk/client-rds';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateDBClusterCommand, CreateDBClusterParameterGroupCommand, CreateDBInstanceCommand, CreateDBParameterGroupCommand, CreateDBProxyCommand,
  CreateDBShardGroupCommand, CreateDBSubnetGroupCommand, CreateEventSubscriptionCommand, CreateOptionGroupCommand, DeleteDBClusterCommand,
  DeleteDBClusterParameterGroupCommand, DeleteDBInstanceCommand, DeleteDBParameterGroupCommand, DeleteDBProxyCommand, DeleteDBShardGroupCommand,
  DeleteDBSubnetGroupCommand, DeleteEventSubscriptionCommand, DeleteOptionGroupCommand, DeregisterDBProxyTargetsCommand, DescribeDBClusterParameterGroupsCommand,
  DescribeDBClusterParametersCommand, DescribeDBClustersCommand, DescribeDBInstancesCommand, DescribeDBParameterGroupsCommand, DescribeDBParametersCommand,
  DescribeDBProxiesCommand, DescribeDBProxyTargetGroupsCommand, DescribeDBShardGroupsCommand, DescribeDBSubnetGroupsCommand, DescribeEventSubscriptionsCommand,
  DescribeOptionGroupsCommand, ModifyDBClusterCommand, ModifyDBClusterParameterGroupCommand, ModifyDBInstanceCommand, ModifyDBParameterGroupCommand,
  ModifyDBProxyTargetGroupCommand, ModifyOptionGroupCommand, RDSClient, RegisterDBProxyTargetsCommand,
} from '@aws-sdk/client-rds';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTopicCommand, DeleteTopicCommand, SNSClient } from '@aws-sdk/client-sns';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';

// ---------------------------------------------------------------- constants

export const INSTANCE = 'AWS::RDS::DBInstance';
export const CLUSTER = 'AWS::RDS::DBCluster';
export const PG = 'AWS::RDS::DBParameterGroup';
export const CPG = 'AWS::RDS::DBClusterParameterGroup';
export const OG = 'AWS::RDS::OptionGroup';
export const SNG = 'AWS::RDS::DBSubnetGroup';
export const SHARD = 'AWS::RDS::DBShardGroup';
export const PROXY = 'AWS::RDS::DBProxy';
export const PTG = 'AWS::RDS::DBProxyTargetGroup';
export const ES = 'AWS::RDS::EventSubscription';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const TOPIC = 'AWS::SNS::Topic';
const ROLE = 'AWS::IAM::Role';
const SECRET = 'AWS::SecretsManager::Secret';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];

/** 作る順（参照される側が先）。 */
export type Kind = 'pg' | 'cpg' | 'og' | 'sng' | 'cluster' | 'instance' | 'shard' | 'proxy' | 'ptg' | 'es';
const KINDS: readonly Kind[] = ['pg', 'cpg', 'og', 'sng', 'cluster', 'instance', 'shard', 'proxy', 'ptg', 'es'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [PG]: 'pg', [CPG]: 'cpg', [OG]: 'og', [SNG]: 'sng', [CLUSTER]: 'cluster', [INSTANCE]: 'instance', [SHARD]: 'shard', [PROXY]: 'proxy', [PTG]: 'ptg', [ES]: 'es',
};
/** 種類ごとの名前の項目（Ref が返す値）。ターゲットグループは名前を作らない（プロキシに 1 つだけ在る default を変える）。 */
export const NAME_FIELD: Readonly<Record<Kind, string | undefined>> = {
  pg: 'DBParameterGroupName', cpg: 'DBClusterParameterGroupName', og: 'OptionGroupName', sng: 'DBSubnetGroupName',
  cluster: 'DBClusterIdentifier', instance: 'DBInstanceIdentifier', shard: 'DBShardGroupIdentifier', proxy: 'DBProxyName', ptg: undefined, es: 'SubscriptionName',
};
/** RDS の ARN の資源の種類（GetAtt の Arn 系を作るため）。 */
const ARN_KIND: Readonly<Record<Kind, string>> = {
  pg: 'pg', cpg: 'cluster-pg', og: 'og', sng: 'subgrp', cluster: 'cluster', instance: 'db', shard: 'shard-group', proxy: 'db-proxy', ptg: 'target-group', es: 'es',
};
const ARN_ATTRS = new Set(['Arn', 'DBInstanceArn', 'DBClusterArn', 'DBParameterGroupArn', 'DBSubnetGroupArn', 'DBProxyArn', 'TargetGroupArn', 'OptionGroupArn']);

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
};

const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);

/** 形だけ正しい値のスタンドイン（エミュレータが在るかを見ないもの）。 */
export function standIn(type: string, id: string, attr?: string): string | undefined {
  switch (type) {
    case ROLE:
      if (attr === undefined) return `cdkpf-${id}`;
      return attr === 'Arn' ? `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-${id}` : undefined;
    case SECRET:
      return attr === undefined || attr === 'Id' ? `arn:aws:secretsmanager:${REGION}:${EMULATOR_ACCOUNT}:secret:cdkpf-${id}-${hexOf(id, 6)}` : undefined;
    default: return undefined;
  }
}

/** エミュレータに本当に作るもの（RDS のリソースと前提）の Ref / GetAtt。 */
function realRef(type: string, id: string, attr?: string): string | undefined {
  const k = KIND_OF[type];
  if (k !== undefined) {
    if (attr === undefined) return k === 'ptg' ? arnToken(id) : refToken(id);
    return ARN_ATTRS.has(attr) ? arnToken(id) : undefined;
  }
  switch (type) {
    case VPC: return attr === undefined || attr === 'VpcId' ? refToken(id) : undefined;
    case SUBNET: return attr === undefined || attr === 'SubnetId' ? refToken(id) : undefined;
    case SG: return attr === undefined || attr === 'GroupId' ? refToken(id) : undefined;
    case TOPIC: return attr === undefined || attr === 'TopicArn' ? refToken(id) : undefined;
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

/**
 * CloudFormation の名前と API の名前が違う項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。
 * CloudFormation のレジストリスキーマ（aws-rds-*）と SDK のモデルを機械的に突き合わせて見つけたもの
 * （2026-12-10、client-rds 3.1188.0）。
 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  CreateDBInstanceMessage: { VPCSecurityGroups: 'VpcSecurityGroupIds', CustomIAMInstanceProfile: 'CustomIamInstanceProfile' },
  AdditionalStorageVolume: { Iops: 'IOPS' },
  CreateDBClusterMessage: { PerformanceInsightsEnabled: 'EnablePerformanceInsights', PerformanceInsightsKmsKeyId: 'PerformanceInsightsKMSKeyId' },
  CreateDBParameterGroupMessage: { Family: 'DBParameterGroupFamily' },
  CreateDBClusterParameterGroupMessage: { Family: 'DBParameterGroupFamily' },
};

/**
 * CloudFormation にしか無い項目（SDK の構造体名 -> 項目）。どれも更新・削除のふるまいだけを決め、作成の API 入力には
 * 対応する項目が無い（同じ突き合わせで見つけたもの。読み取り専用の属性は除く）。
 */
export const CFN_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateDBInstanceMessage: ['AllowMajorVersionUpgrade', 'ApplyImmediately', 'CertificateRotationRestart', 'DeleteAutomatedBackups', 'UseDefaultProcessorFeatures'],
  CreateDBClusterMessage: ['DBInstanceParameterGroupName', 'DeleteAutomatedBackups'],
};

/** 別の API（復元・リードレプリカ・ロールの関連付け・自動バックアップの複製）になる項目。写さずに MapperError にする。 */
const OTHER_API: Readonly<Record<string, readonly string[]>> = {
  CreateDBInstanceMessage: [
    'AssociatedRoles', 'AutomaticBackupReplicationKmsKeyId', 'AutomaticBackupReplicationRegion', 'AutomaticBackupReplicationRetentionPeriod',
    'DBClusterSnapshotIdentifier', 'DBSnapshotIdentifier', 'ReplicaMode', 'RestoreTime', 'SourceDBClusterIdentifier', 'SourceDBInstanceAutomatedBackupsArn',
    'SourceDBInstanceIdentifier', 'SourceDbiResourceId', 'SourceRegion', 'UseLatestRestorableTime',
  ],
  CreateDBClusterMessage: ['RestoreToTime', 'RestoreType', 'SnapshotIdentifier', 'SourceDBClusterIdentifier', 'SourceDbClusterResourceId', 'SourceRegion', 'UseLatestRestorableTime'],
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  // メンバーの特性つき（xmlName など）: [型, { xmlName }]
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
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (drop.includes(k)) continue;
      if (other.includes(k)) throw new MapperError(`${where}.${k}: needs another API than ${s[2].replace(/Message$|Request$/, '')}`);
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

const S = (name: string): any => (rdsSdk as any)[`${name}$`];

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** 作成（ptg は ModifyDBProxyTargetGroup）の入力。 */
  readonly input: Record<string, unknown>;
  /** 作成のあとの呼び出し（パラメータ、オプション、プロキシのターゲット）。 */
  readonly after?: Record<string, unknown>[];
}

export interface Prereq { readonly logicalId: string; readonly type: string; readonly input: Record<string, unknown> }

export interface RdsApiInput {
  /** エミュレータの EC2 / SNS に先に作るもの（VPC、サブネット、セキュリティグループ、トピックの順）。 */
  readonly prereqs: Prereq[];
  /** テンプレートの外にあり DBShardGroup が名指ししている DB クラスター（先に最小の Limitless クラスターを作る）。 */
  readonly accountState: { readonly cluster: string }[];
  /** 作る順（種類の順、同じ種類の中は論理 ID 順）。 */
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
  const kind = KIND_OF[type];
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
    case 'og': {
      const { OptionConfigurations, ...rest } = p;
      input = toShape(rest, S('CreateOptionGroupMessage'), where) as Record<string, unknown>;
      if (OptionConfigurations !== undefined) {
        const opts = toShape(OptionConfigurations, [1, 'com.amazonaws.rds', 'OptionConfigurationList', 0, () => S('OptionConfiguration')], `${where}.OptionConfigurations`) as unknown[];
        if (opts.length) after.push({ OptionsToInclude: opts, ApplyImmediately: true });
      }
      break;
    }
    case 'instance':
    case 'cluster': {
      const { MasterUserSecret, ...rest } = p;
      input = toShape(rest, S(kind === 'instance' ? 'CreateDBInstanceMessage' : 'CreateDBClusterMessage'), where) as Record<string, unknown>;
      if (MasterUserSecret !== undefined) {
        if (!isObj(MasterUserSecret)) throw new MapperError(`${where}.MasterUserSecret: not an object`);
        const unknown = Object.keys(MasterUserSecret).filter((k) => k !== 'KmsKeyId');
        if (unknown.length) throw new MapperError(`unhandled fields in ${where}.MasterUserSecret: ${unknown.join(', ')}`);
        if (MasterUserSecret.KmsKeyId !== undefined) input.MasterUserSecretKmsKeyId = toShape(MasterUserSecret.KmsKeyId, 0, `${where}.MasterUserSecret.KmsKeyId`);
      }
      break;
    }
    case 'ptg': {
      const { ConnectionPoolConfigurationInfo, DBInstanceIdentifiers, DBClusterIdentifiers, ...rest } = p;
      const unknown = Object.keys(rest).filter((k) => !['TargetGroupName', 'DBProxyName'].includes(k));
      if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
      input = {
        TargetGroupName: toShape(rest.TargetGroupName, 0, `${where}.TargetGroupName`),
        DBProxyName: toShape(rest.DBProxyName, 0, `${where}.DBProxyName`),
      };
      if (ConnectionPoolConfigurationInfo !== undefined) {
        input.ConnectionPoolConfig = toShape(ConnectionPoolConfigurationInfo, S('ConnectionPoolConfiguration'), `${where}.ConnectionPoolConfigurationInfo`);
      }
      if (DBInstanceIdentifiers !== undefined || DBClusterIdentifiers !== undefined) {
        const reg: Record<string, unknown> = { TargetGroupName: input.TargetGroupName, DBProxyName: input.DBProxyName };
        if (DBInstanceIdentifiers !== undefined) reg.DBInstanceIdentifiers = toShape(DBInstanceIdentifiers, 64, `${where}.DBInstanceIdentifiers`);
        if (DBClusterIdentifiers !== undefined) reg.DBClusterIdentifiers = toShape(DBClusterIdentifiers, 64, `${where}.DBClusterIdentifiers`);
        after.push(reg);
      }
      break;
    }
    case 'sng': input = toShape(p, S('CreateDBSubnetGroupMessage'), where) as Record<string, unknown>; break;
    case 'shard': input = toShape(p, S('CreateDBShardGroupMessage'), where) as Record<string, unknown>; break;
    case 'proxy': input = toShape(p, S('CreateDBProxyRequest'), where) as Record<string, unknown>; break;
    default: input = toShape(p, S('CreateEventSubscriptionMessage'), where) as Record<string, unknown>; break;
  }
  const nf = NAME_FIELD[kind];
  // 名前は API では必須（CreateDBInstance ほか）。CloudFormation は書かれていなければ生成する
  if (nf !== undefined && input[nf] === undefined) input[nf] = nameToken(logicalId);
  return { logicalId, kind, input, ...(after.length ? { after } : {}) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];
const STAND_IN_TYPES = new Set([ROLE, SECRET]);
/** 前提として作るリソースが受け付ける項目（それ以外は MapperError。Tags は送らない）。 */
const PREREQ_FIELDS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['CidrBlock', 'Tags'],
  [SUBNET]: ['VpcId', 'CidrBlock', 'AvailabilityZone', 'Tags'],
  [SG]: ['GroupDescription', 'GroupName', 'VpcId', 'Tags'],
  [TOPIC]: ['TopicName', 'DisplayName', 'Tags'],
};
const PREREQ_ORDER = [VPC, SUBNET, SG, TOPIC];

function mapPrereq(type: string, props: unknown, logicalId: string, resources: Record<string, any>): Prereq {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const unknown = Object.keys(p).filter((k) => !PREREQ_FIELDS[type].includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${logicalId}.Properties: ${unknown.sort().join(', ')}`);
  const r = resolveValue(p, resources, `${logicalId}.Properties`) as Record<string, any>;
  const { Tags: _t, ...input } = r;
  return { logicalId, type, input };
}

export function toApiInput(template: any): RdsApiInput {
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
  if (!calls.length) throw new MapperError('no AWS::RDS resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  prereqs.sort((a, b) => PREREQ_ORDER.indexOf(a.type) - PREREQ_ORDER.indexOf(b.type) || a.logicalId.localeCompare(b.logicalId));
  // DBShardGroup が名指しするテンプレートの外のクラスター
  const clusters = new Set(calls.filter((c) => c.kind === 'cluster').map((c) => String(c.input.DBClusterIdentifier).toLowerCase()));
  const accountState: { cluster: string }[] = [];
  for (const c of calls.filter((x) => x.kind === 'shard')) {
    const id = c.input.DBClusterIdentifier;
    if (typeof id === 'string' && !id.includes('${cdkpf:') && !clusters.has(id.toLowerCase())) {
      clusters.add(id.toLowerCase());
      accountState.push({ cluster: id });
    }
  }
  return { prereqs, accountState, calls };
}

// ---------------------------------------------------------------- names

/**
 * 書かれた名前の英字と数字を、同じ種類（大文字・小文字・数字）の乱数の文字に替える。長さとほかの文字は残す。
 * `default` の綴り（予約名、`default.` で始まるパラメータグループ名）は残す。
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

/** 名前の置き換え表（書かれた名前と生成の名前 -> 送る名前）。小文字の比較で引く（RDS の識別子は大文字小文字を区別しない）。 */
export function nameMap(input: RdsApiInput): Map<string, string> {
  const m = new Map<string, string>();
  const hex = randomBytes(4).toString('hex');
  for (const c of input.calls) {
    const nf = NAME_FIELD[c.kind];
    const n = nf === undefined ? undefined : c.input[nf];
    if (typeof n !== 'string' || n.includes('${cdkpf:') || m.has(n.toLowerCase())) continue;
    m.set(n.toLowerCase(), n === nameToken(c.logicalId) ? `cdkpf-${c.logicalId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 20)}-${hex}` : rerandomize(n));
  }
  for (const a of input.accountState) if (!m.has(a.cluster.toLowerCase())) m.set(a.cluster.toLowerCase(), rerandomize(a.cluster));
  return m;
}

/** トークンと名前を実際の値に置き換える。名前は文字列の値がまるごと一致したときだけ替える。 */
export function replaceTokens<T>(v: T, refs: Record<string, string>, arns: Record<string, string>, names: Map<string, string>): T {
  const walk = (x: unknown): unknown => {
    if (Array.isArray(x)) return x.map(walk);
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
    if (typeof x !== 'string') return x;
    const named = names.get(x.toLowerCase());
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
/** 作成の入力の項目 -> Describe の出力の読み方（表に無い項目は比べない）。 */
const same = (k: string): Getter => (g) => g?.[k];
const tags: Getter = (g) => g?.TagList;
const ECHO: Readonly<Record<Kind, Readonly<Record<string, Getter>>>> = {
  instance: {
    ...Object.fromEntries(['DBInstanceClass', 'Engine', 'DBName', 'AllocatedStorage', 'MasterUsername', 'AvailabilityZone', 'PreferredMaintenanceWindow',
      'BackupRetentionPeriod', 'PreferredBackupWindow', 'MultiAZ', 'AutoMinorVersionUpgrade', 'LicenseModel', 'Iops', 'StorageThroughput', 'CharacterSetName',
      'NcharCharacterSetName', 'PubliclyAccessible', 'DBClusterIdentifier', 'StorageType', 'StorageEncrypted', 'CopyTagsToSnapshot', 'MonitoringInterval',
      'PromotionTier', 'Timezone', 'DatabaseInsightsMode', 'PerformanceInsightsRetentionPeriod', 'ProcessorFeatures', 'DeletionProtection',
      'MaxAllocatedStorage', 'NetworkType', 'CACertificateIdentifier', 'DedicatedLogVolume', 'EngineLifecycleSupport', 'MultiTenant', 'BackupTarget',
      'DBInstanceIdentifier'].map((k) => [k, same(k)])),
    EnableIAMDatabaseAuthentication: same('IAMDatabaseAuthenticationEnabled'),
    EnablePerformanceInsights: same('PerformanceInsightsEnabled'),
    EnableCloudwatchLogsExports: same('EnabledCloudwatchLogsExports'),
    DBParameterGroupName: (g) => g?.DBParameterGroups?.[0]?.DBParameterGroupName,
    DBSubnetGroupName: (g) => g?.DBSubnetGroup?.DBSubnetGroupName,
    OptionGroupName: (g) => g?.OptionGroupMemberships?.[0]?.OptionGroupName,
    Tags: tags,
  },
  cluster: {
    ...Object.fromEntries(['Engine', 'AvailabilityZones', 'BackupRetentionPeriod', 'DatabaseName', 'PreferredBackupWindow', 'PreferredMaintenanceWindow',
      'MasterUsername', 'StorageEncrypted', 'EngineMode', 'ScalingConfiguration', 'DBClusterInstanceClass', 'AllocatedStorage', 'Iops',
      'PubliclyAccessible', 'AutoMinorVersionUpgrade', 'DeletionProtection', 'CopyTagsToSnapshot', 'ServerlessV2ScalingConfiguration', 'MonitoringInterval',
      'DatabaseInsightsMode', 'PerformanceInsightsRetentionPeriod', 'NetworkType', 'ClusterScalabilityType', 'EngineLifecycleSupport',
      'DBClusterIdentifier'].map((k) => [k, same(k)])),
    EnableIAMDatabaseAuthentication: same('IAMDatabaseAuthenticationEnabled'),
    EnablePerformanceInsights: same('PerformanceInsightsEnabled'),
    EnableCloudwatchLogsExports: same('EnabledCloudwatchLogsExports'),
    EnableHttpEndpoint: same('HttpEndpointEnabled'),
    EnableGlobalWriteForwarding: same('GlobalWriteForwardingRequested'),
    BacktrackWindow: same('BacktrackWindow'),
    DBClusterParameterGroupName: same('DBClusterParameterGroup'),
    DBSubnetGroupName: same('DBSubnetGroup'),
    Tags: tags,
  },
  pg: { DBParameterGroupName: same('DBParameterGroupName'), DBParameterGroupFamily: same('DBParameterGroupFamily'), Description: same('Description') },
  cpg: { DBClusterParameterGroupName: same('DBClusterParameterGroupName'), DBParameterGroupFamily: same('DBParameterGroupFamily'), Description: same('Description') },
  og: { OptionGroupName: same('OptionGroupName'), EngineName: same('EngineName'), MajorEngineVersion: same('MajorEngineVersion'), OptionGroupDescription: same('OptionGroupDescription') },
  sng: { DBSubnetGroupName: same('DBSubnetGroupName'), DBSubnetGroupDescription: same('DBSubnetGroupDescription'), SubnetIds: (g) => g?.Subnets?.map((s: any) => s.SubnetIdentifier) },
  shard: { DBShardGroupIdentifier: same('DBShardGroupIdentifier'), DBClusterIdentifier: same('DBClusterIdentifier'), MaxACU: same('MaxACU'), MinACU: same('MinACU'), ComputeRedundancy: same('ComputeRedundancy'), PubliclyAccessible: same('PubliclyAccessible') },
  proxy: {
    ...Object.fromEntries(['DBProxyName', 'EngineFamily', 'RoleArn', 'VpcSubnetIds', 'RequireTLS', 'IdleClientTimeout', 'DebugLogging', 'DefaultAuthScheme',
      'EndpointNetworkType', 'TargetConnectionNetworkType'].map((k) => [k, same(k)])),
  },
  ptg: { TargetGroupName: same('TargetGroupName'), DBProxyName: same('DBProxyName'), ConnectionPoolConfig: same('ConnectionPoolConfig') },
  es: { SnsTopicArn: same('SnsTopicArn'), SourceType: same('SourceType'), EventCategories: (g) => g?.EventCategoriesList, SourceIds: (g) => g?.SourceIdsList, Enabled: same('Enabled') },
};
/** 大文字小文字を無視して比べる項目（RDS は識別子と時間帯を小文字にして返す）。 */
const CASELESS = new Set(['DBInstanceIdentifier', 'DBClusterIdentifier', 'DBParameterGroupName', 'DBClusterParameterGroupName', 'DBSubnetGroupName',
  'OptionGroupName', 'DBShardGroupIdentifier', 'DBProxyName', 'PreferredMaintenanceWindow', 'PreferredBackupWindow', 'DBParameterGroupFamily', 'CharacterSetName']);
/** 順序を問わない（集合として返る）項目。 */
const UNORDERED = new Set(['AvailabilityZones', 'EnableCloudwatchLogsExports', 'SubnetIds', 'VpcSubnetIds', 'EventCategories', 'SourceIds']);

function sameValue(k: string, sent: unknown, got: unknown): boolean {
  const c = (x: unknown) => JSON.stringify(canonicalJson(x));
  if (CASELESS.has(k) && typeof sent === 'string' && typeof got === 'string') return sent.toLowerCase() === got.toLowerCase();
  if (UNORDERED.has(k) && Array.isArray(sent) && Array.isArray(got)) return c([...sent].map(c).sort()) === c([...got].map(c).sort());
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

interface Clients { readonly rds: RDSClient; readonly ec2: EC2Client; readonly sns: SNSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { rds: new RDSClient(clientConfig(conn)), ec2: new EC2Client(clientConfig(conn)), sns: new SNSClient(clientConfig(conn)) };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const arnOf = (kind: Kind, name: string) => `arn:aws:rds:${REGION}:${EMULATOR_ACCOUNT}:${ARN_KIND[kind]}:${name}`;
const notFound = (e: any) => /NotFound/.test(String(e?.name ?? e?.Code ?? ''));

async function describe(c: RDSClient, kind: Kind, name: string, input?: Record<string, unknown>): Promise<any> {
  switch (kind) {
    case 'instance': return (await c.send(new DescribeDBInstancesCommand({ DBInstanceIdentifier: name }))).DBInstances?.[0];
    case 'cluster': return (await c.send(new DescribeDBClustersCommand({ DBClusterIdentifier: name }))).DBClusters?.[0];
    case 'pg': return (await c.send(new DescribeDBParameterGroupsCommand({ DBParameterGroupName: name }))).DBParameterGroups?.[0];
    case 'cpg': return (await c.send(new DescribeDBClusterParameterGroupsCommand({ DBClusterParameterGroupName: name }))).DBClusterParameterGroups?.[0];
    case 'og': return (await c.send(new DescribeOptionGroupsCommand({ OptionGroupName: name }))).OptionGroupsList?.[0];
    case 'sng': return (await c.send(new DescribeDBSubnetGroupsCommand({ DBSubnetGroupName: name }))).DBSubnetGroups?.[0];
    case 'shard': return (await c.send(new DescribeDBShardGroupsCommand({ DBShardGroupIdentifier: name }))).DBShardGroups?.[0];
    case 'proxy': return (await c.send(new DescribeDBProxiesCommand({ DBProxyName: name }))).DBProxies?.[0];
    case 'ptg': return (await c.send(new DescribeDBProxyTargetGroupsCommand({ DBProxyName: String(input?.DBProxyName), TargetGroupName: String(input?.TargetGroupName) }))).TargetGroups?.[0];
    default: return (await c.send(new DescribeEventSubscriptionsCommand({ SubscriptionName: name }))).EventSubscriptionsList?.[0];
  }
}

const statusOf = (kind: Kind, got: any): string | undefined => (kind === 'instance' ? got?.DBInstanceStatus : got?.Status);
const SETTLES = new Set<Kind>(['instance', 'cluster', 'proxy', 'shard']);
const TRANSITIONAL = new Set(['creating', 'backing-up', 'modifying', 'configuring-enhanced-monitoring', 'configuring-log-exports', 'rebooting',
  'resetting-master-credentials', 'renaming', 'upgrading', 'starting', 'storage-optimization', 'configuring-iam-database-auth']);

/** available（またはそれ以外の終わりの状態）になるまで待つ。CloudFormation は available まで待つ。 */
async function settle(c: RDSClient, kind: Kind, name: string): Promise<{ status?: string; got?: any }> {
  for (let i = 0; i < 300; i++) {
    const got = await describe(c, kind, name);
    const status = statusOf(kind, got);
    if (status === undefined || !TRANSITIONAL.has(status)) return { status, got };
    await sleep(200);
  }
  return { status: 'creating' };
}

/** 消して、消えるまで待つ（残すとエミュレータの上限と名前の衝突で後の変異体が偽の疑いになる）。 */
async function remove(c: RDSClient, kind: Kind, name: string, input: Record<string, unknown>): Promise<void> {
  if (SETTLES.has(kind)) await settle(c, kind, name).catch(() => undefined);
  if (input.DeletionProtection === true) {
    if (kind === 'instance') await c.send(new ModifyDBInstanceCommand({ DBInstanceIdentifier: name, DeletionProtection: false, ApplyImmediately: true })).catch(() => undefined);
    if (kind === 'cluster') await c.send(new ModifyDBClusterCommand({ DBClusterIdentifier: name, DeletionProtection: false, ApplyImmediately: true })).catch(() => undefined);
    await settle(c, kind, name).catch(() => undefined);
  }
  const del = async () => {
    switch (kind) {
      case 'instance': return c.send(new DeleteDBInstanceCommand({ DBInstanceIdentifier: name, SkipFinalSnapshot: true, DeleteAutomatedBackups: true }));
      case 'cluster': return c.send(new DeleteDBClusterCommand({ DBClusterIdentifier: name, SkipFinalSnapshot: true }));
      case 'pg': return c.send(new DeleteDBParameterGroupCommand({ DBParameterGroupName: name }));
      case 'cpg': return c.send(new DeleteDBClusterParameterGroupCommand({ DBClusterParameterGroupName: name }));
      case 'og': return c.send(new DeleteOptionGroupCommand({ OptionGroupName: name }));
      case 'sng': return c.send(new DeleteDBSubnetGroupCommand({ DBSubnetGroupName: name }));
      case 'shard': return c.send(new DeleteDBShardGroupCommand({ DBShardGroupIdentifier: name }));
      case 'proxy': return c.send(new DeleteDBProxyCommand({ DBProxyName: name }));
      case 'ptg': {
        if (input.DBInstanceIdentifiers || input.DBClusterIdentifiers) {
          return c.send(new DeregisterDBProxyTargetsCommand({
            DBProxyName: String(input.DBProxyName), TargetGroupName: String(input.TargetGroupName),
            DBInstanceIdentifiers: input.DBInstanceIdentifiers as string[] | undefined, DBClusterIdentifiers: input.DBClusterIdentifiers as string[] | undefined,
          }));
        }
        return undefined;
      }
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
  if (kind === 'ptg') return;
  for (let i = 0; i < 300; i++) {
    try {
      await describe(c, kind, name);
    } catch (e) {
      if (notFound(e)) return;
    }
    await sleep(200);
  }
}

async function create(c: RDSClient, call: ResourceCall, input: Record<string, unknown>): Promise<void> {
  switch (call.kind) {
    case 'pg': await c.send(new CreateDBParameterGroupCommand(input as any)); return;
    case 'cpg': await c.send(new CreateDBClusterParameterGroupCommand(input as any)); return;
    case 'og': await c.send(new CreateOptionGroupCommand(input as any)); return;
    case 'sng': await c.send(new CreateDBSubnetGroupCommand(input as any)); return;
    case 'cluster': await c.send(new CreateDBClusterCommand(input as any)); return;
    case 'instance': await c.send(new CreateDBInstanceCommand(input as any)); return;
    case 'shard': await c.send(new CreateDBShardGroupCommand(input as any)); return;
    case 'proxy': await c.send(new CreateDBProxyCommand(input as any)); return;
    case 'ptg': await c.send(new ModifyDBProxyTargetGroupCommand(input as any)); return;
    default: await c.send(new CreateEventSubscriptionCommand(input as any));
  }
}

async function afterCall(c: RDSClient, kind: Kind, name: string, x: Record<string, unknown>): Promise<void> {
  switch (kind) {
    case 'pg': await c.send(new ModifyDBParameterGroupCommand({ DBParameterGroupName: name, ...x } as any)); return;
    case 'cpg': await c.send(new ModifyDBClusterParameterGroupCommand({ DBClusterParameterGroupName: name, ...x } as any)); return;
    case 'og': await c.send(new ModifyOptionGroupCommand({ OptionGroupName: name, ...x } as any)); return;
    case 'ptg': await c.send(new RegisterDBProxyTargetsCommand(x as any)); return;
    default: throw new Error(`no follow-up call for ${kind}`);
  }
}

/** パラメータの往復（DescribeDB[Cluster]Parameters の Source=user）。 */
async function parameterRoundTrip(c: RDSClient, kind: 'pg' | 'cpg', name: string, after: Record<string, unknown>[], at: string): Promise<string[]> {
  const sent = after.flatMap((x) => x.Parameters as { ParameterName: string; ParameterValue: string }[]);
  if (!sent.length) return [];
  const got = kind === 'pg'
    ? (await c.send(new DescribeDBParametersCommand({ DBParameterGroupName: name, Source: 'user' }))).Parameters ?? []
    : (await c.send(new DescribeDBClusterParametersCommand({ DBClusterParameterGroupName: name, Source: 'user' }))).Parameters ?? [];
  const byName = new Map(got.map((p) => [p.ParameterName, p.ParameterValue]));
  return sent.filter((p) => byName.get(p.ParameterName) !== p.ParameterValue)
    .map((p) => `${at}Parameters.${p.ParameterName}: submitted ${JSON.stringify(p.ParameterValue)} != returned ${JSON.stringify(byName.get(p.ParameterName))}`);
}

/** テンプレートの外のクラスターの最小の形（アカウントの状態の代わり）。 */
const accountStateCluster = (name: string) => ({
  DBClusterIdentifier: name, Engine: 'aurora-postgresql', EngineVersion: '16.4-limitless', ClusterScalabilityType: 'limitless',
  MasterUsername: 'cdkpfuser', MasterUserPassword: 'cdkpfpass123', EnablePerformanceInsights: true, PerformanceInsightsRetentionPeriod: 31,
  MonitoringInterval: 0,
});

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: RdsApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { rds, ec2, sns } = clients(conn);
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
    // 前提（EC2 / SNS）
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
    for (const a of input.accountState) {
      const name = names.get(a.cluster.toLowerCase()) ?? a.cluster;
      const stateInput = accountStateCluster(name);
      try {
        await rds.send(new CreateDBClusterCommand(stateInput as any));
      } catch (e) {
        return fail(`account state cluster ${a.cluster}`, e);
      }
      cleanup.push(() => remove(rds, 'cluster', name, stateInput));
      await settle(rds, 'cluster', name).catch(() => undefined);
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
      const nf = NAME_FIELD[r.kind];
      const name = nf === undefined ? `${send.DBProxyName}/${send.TargetGroupName}` : String(send[nf]);
      try {
        await create(rds, r, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      cleanup.push(() => remove(rds, r.kind, name, { ...send, ...(after[0] ?? {}) }));
      refs[r.logicalId] = name;
      arns[r.logicalId] = arnOf(r.kind, name);
      if (SETTLES.has(r.kind)) {
        let s: { status?: string; got?: any };
        try {
          s = await settle(rds, r.kind, name);
        } catch (e) {
          return fail('describe', e);
        }
        if (s.status !== 'available' && s.status !== 'active') {
          if (s.status === 'creating') return { outcome: 'inconclusive', stage: 'settle', errorCode: 'creating', errorMessage: 'still creating after 60 s' };
          return { outcome: 'rejected', errorCode: `status:${s.status}`, errorMessage: String(s.got?.StatusInfos?.[0]?.Message ?? s.status) };
        }
      }
      for (const x of after) {
        try {
          await afterCall(rds, r.kind, name, x);
        } catch (e) {
          return reject(e, `follow-up ${r.kind} ${r.logicalId}`);
        }
      }
      created.push({ call: r, name, send, after });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        const got = await describe(rds, x.call.kind, x.name, x.send);
        mismatches.push(...roundTrip(x.call.kind, x.send, got, `${x.call.logicalId}.`));
        if (x.call.kind === 'pg' || x.call.kind === 'cpg') mismatches.push(...await parameterRoundTrip(rds, x.call.kind, x.name, x.after, `${x.call.logicalId}.`));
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

const rdsIds = (template: any): string[] => Object.keys(template?.Resources ?? {}).sort().filter((id) => KIND_OF[template.Resources[id]?.Type] !== undefined);

/**
 * 変異の対象にするリソース: pass と fail で同じ論理 ID・同じタイプなのにプロパティが違う最初の RDS リソース、
 * 無ければ論理 ID 順で最初の RDS リソース。
 */
export function targetOf(pass: any, fail?: any): string {
  const ids = rdsIds(pass);
  if (!ids.length) throw new MapperError('no AWS::RDS resource');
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
  Engine: ['mysql', 'mariadb', 'postgres', 'aurora-mysql', 'aurora-postgresql', 'sqlserver-ex', 'sqlserver-web', 'sqlserver-se', 'oracle-se2', 'oracle-ee', 'db2-se', 'MySQL', 'aurora'],
  EngineName: ['mysql', 'mariadb', 'postgres', 'sqlserver-ex', 'oracle-ee', 'MySQL'],
  StorageType: ['gp2', 'gp3', 'io1', 'io2', 'standard', 'aurora', 'aurora-iopt1', 'GP3'],
  LicenseModel: ['license-included', 'bring-your-own-license', 'general-public-license', 'postgresql-license', 'marketplace-license'],
  EngineMode: ['provisioned', 'serverless', 'parallelquery', 'global', 'multimaster', 'Provisioned'],
  NetworkType: ['IPV4', 'DUAL', 'ipv4'],
  DatabaseInsightsMode: ['standard', 'advanced', 'Advanced'],
  ClusterScalabilityType: ['standard', 'limitless'],
  EngineLifecycleSupport: ['open-source-rds-extended-support', 'open-source-rds-extended-support-disabled'],
  MasterUserAuthenticationType: ['password', 'iam-db-auth'],
  EngineFamily: ['MYSQL', 'POSTGRESQL', 'SQLSERVER', 'mysql'],
  AuthScheme: ['SECRETS', 'secrets'],
  IAMAuth: ['DISABLED', 'REQUIRED', 'ENABLED', 'disabled'],
  ClientPasswordAuthType: ['MYSQL_NATIVE_PASSWORD', 'MYSQL_CACHING_SHA2_PASSWORD', 'POSTGRES_SCRAM_SHA_256', 'POSTGRES_MD5', 'SQL_SERVER_AUTHENTICATION'],
  DefaultAuthScheme: ['NONE', 'IAM_AUTH'],
  SourceType: ['db-instance', 'db-cluster', 'db-parameter-group', 'db-security-group', 'db-snapshot', 'db-cluster-snapshot', 'db-proxy', 'zero-etl', 'custom-engine-version', 'blue-green-deployment', 'db-shard-group', 'DB-INSTANCE'],
  ComputeRedundancy: [0, 1, 2, 3],
  MonitoringInterval: [0, 1, 5, 10, 15, 30, 60, 2, 45, 61],
  DBInstanceClass: ['db.t4g.micro', 'db.t3.micro', 'db.t3.small', 'db.m5.large', 'db.r6g.large', 'db.serverless', 'db.t2.micro', 'db.m1.small', 'db.x2g.16xlarge', 't3.micro'],
  DBClusterInstanceClass: ['db.m6gd.large', 'db.r6gd.large', 'db.r6g.large', 'db.serverless'],
  CharacterSetName: ['AL32UTF8', 'UTF8', 'WE8ISO8859P1', 'Latin1_General_CI_AS'],
  Timezone: ['UTC', 'Tokyo Standard Time', 'Pacific Standard Time', 'Asia/Tokyo'],
  EnableCloudwatchLogsExports: ['audit', 'error', 'general', 'slowquery', 'postgresql', 'upgrade', 'agent', 'alert', 'listener', 'trace', 'iam-db-auth-error', 'instance'],
  EventCategories: ['availability', 'backup', 'configuration change', 'creation', 'deletion', 'failover', 'failure', 'maintenance', 'notification', 'recovery', 'restoration', 'low storage'],
  DomainIAMRoleName: ['rds-directoryservice-access-role', ''],
};

const WINDOWS: Record<string, string[]> = {
  PreferredBackupWindow: ['03:00-03:30', '03:00-03:29', '23:45-00:15', '03:00-04:00', '3:00-4:00', '03:00-03:00', '25:00-26:00', '03:00', 'sun:03:00-sun:04:00', ''],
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

/** fail テンプレートとの差を 1 か所ずつ pass に持ち込む。 */
function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

const NAMES = ['a'.repeat(63), 'a'.repeat(64), 'a'.repeat(255), 'a'.repeat(256), 'a--b', 'a-', '1a', 'a b', 'a_b', 'A-B9', 'default', 'テスト用', ''];
const NAME_KEYS = ['DBInstanceIdentifier', 'DBClusterIdentifier', 'DBParameterGroupName', 'DBClusterParameterGroupName', 'OptionGroupName',
  'DBSubnetGroupName', 'DBShardGroupIdentifier', 'DBProxyName', 'SubscriptionName'];
const MASTER_USERNAMES = ['a', 'a'.repeat(16), 'a'.repeat(17), 'a'.repeat(63), 'a'.repeat(64), 'admin', 'rdsadmin', 'postgres', '1abc', 'a_b', 'a-b', ''];
const PASSWORDS = ['a'.repeat(7), 'a'.repeat(8), 'a'.repeat(41), 'a'.repeat(128), 'a'.repeat(129), 'bench@pass1', 'bench/pass1', 'bench"pass1', 'bench pass1'];
const DB_NAMES = ['a', '1abc', 'a_b', 'a-b', 'a'.repeat(63), 'a'.repeat(64), 'postgres', 'template0', ''];

/** 名前・ユーザー名・パスワード・DB 名の文字種と長さの両側。 */
function* gNames(base: P): Gen {
  for (const k of NAME_KEYS) if (k in base && !intrinsic(base[k])) for (const n of NAMES) yield ['name', { ...clone(base), [k]: n }];
  if ('MasterUsername' in base) for (const n of MASTER_USERNAMES) yield ['master-username', { ...clone(base), MasterUsername: n }];
  if ('MasterUserPassword' in base) for (const n of PASSWORDS) yield ['password', { ...clone(base), MasterUserPassword: n }];
  for (const k of ['DBName', 'DatabaseName']) if (k in base) for (const n of DB_NAMES) yield ['db-name', { ...clone(base), [k]: n }];
}

/** 項目を足す（pass に無いものを、よくある値で）。 */
const ADDITIONS: Readonly<Record<Kind, Readonly<Record<string, unknown>>>> = {
  instance: {
    Port: 1150, MultiAZ: true, StorageType: 'gp3', Iops: 3000, StorageThroughput: 125, MaxAllocatedStorage: 100, BackupRetentionPeriod: 0,
    PreferredBackupWindow: '03:00-03:30', PreferredMaintenanceWindow: 'sun:05:00-sun:05:30', MonitoringInterval: 60, EnablePerformanceInsights: true,
    PerformanceInsightsRetentionPeriod: 7, EnableIAMDatabaseAuthentication: true, ManageMasterUserPassword: true, PromotionTier: 1, DeletionProtection: true,
    StorageEncrypted: true, PubliclyAccessible: true, DBName: 'benchdb', AvailabilityZone: 'us-east-1a', CharacterSetName: 'AL32UTF8', Timezone: 'UTC',
    LicenseModel: 'license-included', EnableCloudwatchLogsExports: ['postgresql'], ProcessorFeatures: [{ Name: 'coreCount', Value: '2' }],
    DatabaseInsightsMode: 'advanced', NetworkType: 'DUAL', DedicatedLogVolume: true, MultiTenant: true, EngineVersion: '16',
  },
  cluster: {
    Port: 1150, BacktrackWindow: 3600, StorageType: 'aurora-iopt1', AllocatedStorage: 100, Iops: 1000, DBClusterInstanceClass: 'db.r6gd.large',
    ServerlessV2ScalingConfiguration: { MinCapacity: 0.5, MaxCapacity: 1 }, EngineMode: 'serverless', ScalingConfiguration: { MinCapacity: 2, MaxCapacity: 4 },
    EnableHttpEndpoint: true, EnableGlobalWriteForwarding: true, PubliclyAccessible: true, AvailabilityZones: ['us-east-1a', 'us-east-1b'],
    MonitoringInterval: 60, PerformanceInsightsEnabled: true, PerformanceInsightsRetentionPeriod: 7, DatabaseInsightsMode: 'advanced',
    ClusterScalabilityType: 'limitless', EnableCloudwatchLogsExports: ['postgresql'], ManageMasterUserPassword: true, DeletionProtection: true,
    EnableIAMDatabaseAuthentication: true, StorageEncrypted: true, DatabaseName: 'benchdb', EngineVersion: '16.4',
  },
  pg: {}, cpg: {}, og: {}, sng: {}, shard: { ComputeRedundancy: 1, PubliclyAccessible: true },
  proxy: { RequireTLS: true, IdleClientTimeout: 1800, DebugLogging: true, DefaultAuthScheme: 'IAM_AUTH' },
  ptg: {}, es: { Enabled: false, SourceType: 'db-instance', EventCategories: ['failover'], SourceIds: ['cdkpf-x'] },
};

function* gAdditions(kind: Kind, base: P): Gen {
  for (const [k, v] of Object.entries(ADDITIONS[kind])) if (!(k in base)) yield ['added', { ...clone(base), [k]: clone(v) }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const rds: ApiFamily = {
  name: 'rds',
  resourceTypes: [INSTANCE, CLUSTER, PG, CPG, OG, SNG, SHARD, PROXY, PTG, ES],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-rds-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-rds-cluster-express-default-port': 'the CloudFormation handler answers only status 500 for WithExpressConfiguration, so the fail template keeps the cluster under a never-true Condition and a probe custom resource sends CreateDBCluster (AGENTS.md "A rule whose CloudFormation handler is broken")',
    'pf-rds-cluster-express-postgresql-only': 'the CloudFormation handler answers only status 500 for WithExpressConfiguration, so the fail template keeps the cluster under a never-true Condition and a probe custom resource sends CreateDBCluster (AGENTS.md "A rule whose CloudFormation handler is broken")',
  },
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
    for (const id of rdsIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(rdsIds(template).map((id) => [id, propsOf(template, id)])),
};
