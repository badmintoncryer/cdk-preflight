/**
 * emulator-sweep の Redshift ファミリー（プロビジョンド クラスターとその周り、Redshift Serverless の名前空間とワークグループ）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Redshift リソースを依存の順に API で作る:
 *   AWS::Redshift::ClusterParameterGroup -> CreateClusterParameterGroup（+ Parameters を 20 個ずつ ModifyClusterParameterGroup）、
 *                                           DescribeClusterParameterGroups / DescribeClusterParameters（Source=user）で往復
 *   AWS::Redshift::ClusterSubnetGroup    -> CreateClusterSubnetGroup（名前は CloudFormation では書けず、常に生成）、
 *                                           DescribeClusterSubnetGroups で往復
 *   AWS::Redshift::SnapshotSchedule      -> CreateSnapshotSchedule、DescribeSnapshotSchedules で往復
 *   AWS::Redshift::Cluster               -> CreateCluster（available まで待つ）、そのあと CloudFormation のハンドラーと同じく
 *                                           DeferMaintenance* -> ModifyClusterMaintenance、LoggingProperties -> EnableLogging、
 *                                           DestinationRegion / SnapshotCopy* -> EnableSnapshotCopy、DescribeClusters で往復
 *   AWS::Redshift::Snapshot              -> CreateClusterSnapshot（available まで待つ）、DescribeClusterSnapshots で往復
 *   AWS::Redshift::UsageLimit            -> CreateUsageLimit、DescribeUsageLimits で往復
 *   AWS::Redshift::EventSubscription     -> CreateEventSubscription、DescribeEventSubscriptions で往復
 *   AWS::Redshift::ScheduledAction       -> CreateScheduledAction、DescribeScheduledActions で往復
 *   AWS::Redshift::EndpointAccess        -> CreateEndpointAccess（active まで待つ）、DescribeEndpointAccess で往復
 *   AWS::RedshiftServerless::Namespace   -> CreateNamespace（+ SnapshotCopyConfigurations の要素ごとに CreateSnapshotCopyConfiguration）、
 *                                           GetNamespace で往復
 *   AWS::RedshiftServerless::Workgroup   -> CreateWorkgroup（AVAILABLE まで待つ）、GetWorkgroup で往復
 * 待つのは CloudFormation が待つから（それ以外の終わりの状態は作成失敗なので拒否と数える）。
 * CloudFormation のレジストリスキーマ（aws-redshift-*.json / aws-redshiftserverless-*.json）と SDK のモデル（client-redshift /
 * client-redshift-serverless）を 2026-12-16 に機械的に突き合わせた。プロビジョンドは同じ名前、Serverless は API の名前が
 * 小文字始まり（入れ子の ConfigParameters / Tags / PricePerformanceTarget の中も同じ）。モデルに無い項目は MapperError。
 * CloudFormation にしか無い項目のうち、削除のふるまいだけを決めるもの（FinalSnapshotName / FinalSnapshotRetentionPeriod）は落とし、
 * 復元・リサイズ・リソースポリシーなど別の API を叩くもの（SnapshotIdentifier、Classic、NamespaceResourcePolicy、
 * RotateEncryptionKey、Workgroup の SnapshotArn ほか）は MapperError。
 * 名前（ClusterIdentifier ほか）が無ければ CloudFormation と同じく生成する。書かれた名前は英字と数字を同じ種類の乱数の文字に
 * 替えて送る（長さとほかの文字は残すので書式の検査はそのまま効く。`default` の綴りは残す）。
 *
 * テンプレートのほかのリソース:
 *   AWS::EC2::VPC / Subnet / SecurityGroup / EIP -> エミュレータの EC2 に本当に作る
 *   AWS::IAM::Role -> エミュレータの IAM に本当に作る（CreateScheduledAction は信頼ポリシーを見る:
 *     `The IAM role ... must delegate access to Amazon Redshift scheduler.`、2026-12-16 に実測）
 *   AWS::SNS::Topic（+ AWS::SNS::TopicPolicy） -> エミュレータの SNS に本当に作る（CreateEventSubscription は在るかを見る:
 *     `SNSTopicArnNotFound`、実測）
 *   AWS::KMS::Key -> 接続ごとに 1 つエミュレータの KMS に作ったキーを使い回す（Serverless の ManageAdminPassword は
 *     AdminPasswordSecretKmsKeyId のキーで Secrets Manager のシークレットを作るので、無いキーは
 *     `the admin credentials secret could not be created` になる。2026-12-16 に実測）
 *   AWS::SQS::Queue / AWS::SQS::QueuePolicy / AWS::SNS::Subscription -> Redshift のどの呼び出しも読まないので作らない（スタンドイン）
 *   それ以外と Condition 付きのリソースは MapperError。
 */
import { randomBytes, randomInt } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency / bundledDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AllocateAddressCommand, CreateSecurityGroupCommand, CreateSubnetCommand, CreateVpcCommand, DeleteSecurityGroupCommand, DeleteSubnetCommand,
  DeleteVpcCommand, EC2Client, ReleaseAddressCommand,
} from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AttachRolePolicyCommand, CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, DetachRolePolicyCommand, IAMClient, PutRolePolicyCommand,
} from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateKeyCommand, KMSClient } from '@aws-sdk/client-kms';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as rsSdk from '@aws-sdk/client-redshift';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateClusterCommand, CreateClusterParameterGroupCommand, CreateClusterSnapshotCommand, CreateClusterSubnetGroupCommand, CreateEndpointAccessCommand,
  CreateEventSubscriptionCommand, CreateScheduledActionCommand, CreateSnapshotScheduleCommand, CreateUsageLimitCommand, DeleteClusterCommand,
  DeleteClusterParameterGroupCommand, DeleteClusterSnapshotCommand, DeleteClusterSubnetGroupCommand, DeleteEndpointAccessCommand,
  DeleteEventSubscriptionCommand, DeleteScheduledActionCommand, DeleteSnapshotScheduleCommand, DeleteUsageLimitCommand, DescribeClusterParameterGroupsCommand,
  DescribeClusterParametersCommand, DescribeClustersCommand, DescribeClusterSnapshotsCommand, DescribeClusterSubnetGroupsCommand,
  DescribeEndpointAccessCommand, DescribeEventSubscriptionsCommand, DescribeScheduledActionsCommand, DescribeSnapshotSchedulesCommand,
  DescribeUsageLimitsCommand, EnableLoggingCommand, EnableSnapshotCopyCommand, ModifyClusterMaintenanceCommand, ModifyClusterParameterGroupCommand,
  RedshiftClient,
} from '@aws-sdk/client-redshift';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as rssSdk from '@aws-sdk/client-redshift-serverless';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateNamespaceCommand, CreateSnapshotCopyConfigurationCommand, CreateWorkgroupCommand, DeleteNamespaceCommand, DeleteWorkgroupCommand,
  GetNamespaceCommand, GetWorkgroupCommand, RedshiftServerlessClient,
} from '@aws-sdk/client-redshift-serverless';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTopicCommand, DeleteTopicCommand, SetTopicAttributesCommand, SNSClient } from '@aws-sdk/client-sns';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';

// ---------------------------------------------------------------- constants

export const CLUSTER = 'AWS::Redshift::Cluster';
export const PG = 'AWS::Redshift::ClusterParameterGroup';
export const SNG = 'AWS::Redshift::ClusterSubnetGroup';
export const SS = 'AWS::Redshift::SnapshotSchedule';
export const SNAP = 'AWS::Redshift::Snapshot';
export const UL = 'AWS::Redshift::UsageLimit';
export const ES = 'AWS::Redshift::EventSubscription';
export const SA = 'AWS::Redshift::ScheduledAction';
export const EA = 'AWS::Redshift::EndpointAccess';
export const NS = 'AWS::RedshiftServerless::Namespace';
export const WG = 'AWS::RedshiftServerless::Workgroup';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const EIP = 'AWS::EC2::EIP';
const ROLE = 'AWS::IAM::Role';
const TOPIC = 'AWS::SNS::Topic';
const TOPIC_POLICY = 'AWS::SNS::TopicPolicy';
const KEY = 'AWS::KMS::Key';
const QUEUE = 'AWS::SQS::Queue';
const QUEUE_POLICY = 'AWS::SQS::QueuePolicy';
const SUBSCRIPTION = 'AWS::SNS::Subscription';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];
/** AWS::StackId の代わり（名前をスタック ID から作るテンプレートが多い）。 */
const STACK_ID = `arn:aws:cloudformation:${REGION}:${EMULATOR_ACCOUNT}:stack/cdkpf/5f3c9a10-1111-2222-3333-444455556666`;

/** 作る順（参照される側が先）。 */
export type Kind = 'pg' | 'sng' | 'ss' | 'cluster' | 'snap' | 'ul' | 'es' | 'sa' | 'ea' | 'ns' | 'wg';
const KINDS: readonly Kind[] = ['pg', 'sng', 'ss', 'cluster', 'snap', 'ul', 'es', 'sa', 'ea', 'ns', 'wg'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [PG]: 'pg', [SNG]: 'sng', [SS]: 'ss', [CLUSTER]: 'cluster', [SNAP]: 'snap', [UL]: 'ul', [ES]: 'es', [SA]: 'sa', [EA]: 'ea', [NS]: 'ns', [WG]: 'wg',
};
/** 種類ごとの名前の項目（API 入力の名前。Ref が返す値）。使用制限は名前を持たず、作成の答えの UsageLimitId が Ref。 */
export const NAME_FIELD: Readonly<Record<Kind, string | undefined>> = {
  pg: 'ParameterGroupName', sng: 'ClusterSubnetGroupName', ss: 'ScheduleIdentifier', cluster: 'ClusterIdentifier', snap: 'SnapshotIdentifier', ul: undefined,
  es: 'SubscriptionName', sa: 'ScheduledActionName', ea: 'EndpointName', ns: 'namespaceName', wg: 'workgroupName',
};
const SERVERLESS = new Set<Kind>(['ns', 'wg']);

/** 呼び出しのときに本物の値に替えるトークン（API 入力の重複排除・JSONL にはトークンのまま残る）。 */
export const refToken = (id: string) => `\${cdkpf:ref:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(ref|arn):([^}]+)\}/g;
/** CloudFormation が生成する名前の代わり（小文字・数字・ハイフン。call で乱数に替える）。 */
export const nameToken = (id: string) => `cdkpf-${id.toLowerCase().replace(/[^a-z0-9]/g, '')}-gen`;

/** 接続ごとに 1 つ作って使い回す KMS キーのトークン名（テンプレートの AWS::KMS::Key も、足した KmsKeyId もこれを指す）。 */
export const SHARED_KEY = '__cdkpf_kms';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const lowerFirst = (k: string) => k.charAt(0).toLowerCase() + k.slice(1);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
  'AWS::StackId': STACK_ID,
};

/** 形だけ正しい値のスタンドイン（エミュレータが在るかを見ないもの、Redshift の呼び出しが読まないもの）。 */
export function standIn(type: string, id: string, attr?: string): string | undefined {
  switch (type) {
    case QUEUE:
      if (attr === undefined || attr === 'QueueUrl') return `https://sqs.${REGION}.amazonaws.com/${EMULATOR_ACCOUNT}/cdkpf-${id}`;
      if (attr === 'Arn') return `arn:aws:sqs:${REGION}:${EMULATOR_ACCOUNT}:cdkpf-${id}`;
      return attr === 'QueueName' ? `cdkpf-${id}` : undefined;
    default: return undefined;
  }
}

/** エミュレータに本当に作るものの Ref / GetAtt。 */
function realRef(type: string, id: string, attr?: string): string | undefined {
  const k = KIND_OF[type];
  if (k !== undefined) {
    if (attr === undefined) return refToken(id);
    if ((k === 'ns' && attr === 'Namespace.NamespaceArn') || (k === 'wg' && attr === 'Workgroup.WorkgroupArn')) return arnToken(id);
    return undefined;
  }
  switch (type) {
    case VPC: return attr === undefined || attr === 'VpcId' ? refToken(id) : undefined;
    case SUBNET: return attr === undefined || attr === 'SubnetId' ? refToken(id) : undefined;
    case SG: return attr === undefined || attr === 'GroupId' ? refToken(id) : undefined;
    case EIP: return attr === undefined || attr === 'PublicIp' ? refToken(id) : attr === 'AllocationId' ? arnToken(id) : undefined;
    case ROLE: return attr === undefined ? refToken(id) : attr === 'Arn' ? arnToken(id) : undefined;
    case TOPIC: return attr === undefined || attr === 'TopicArn' ? refToken(id) : undefined;
    // KMS キーは接続ごとに 1 つだけ本当に作って使い回す（エミュレータは 500 個までしか持たない）
    case KEY: return attr === undefined || attr === 'KeyId' ? refToken(SHARED_KEY) : attr === 'Arn' ? arnToken(SHARED_KEY) : undefined;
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
    const [id, ...rest] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    const attr = rest.join('.');
    const r = typeof id === 'string' && attr ? ref(id, attr) : undefined;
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
      const [id, ...attr] = name.split('.');
      const r = ref(id, attr.length ? attr.join('.') : undefined);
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

/** CloudFormation の値を SDK スキーマの型に写す。Serverless の構造体は API の名前が小文字始まり。知らない項目は MapperError。 */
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
    if (s === 4) {
      // タイムスタンプ: CloudFormation は ISO 8601 の文字列で書く。読めない文字列は API に届く前に SDK が落とすので MapperError
      if (typeof v !== 'string' || Number.isNaN(Date.parse(v))) throw new MapperError(`${where}: not a timestamp: ${JSON.stringify(v)}`);
      return new Date(v);
    }
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const lower = String(s[1]).endsWith('redshiftserverless');
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const api = lower ? lowerFirst(k) : k;
      const i = lower && k === api ? -1 : names.indexOf(api);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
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

const S = (name: string): any => (rsSdk as any)[`${name}$`];
const SS_ = (name: string): any => (rssSdk as any)[`${name}$`];

const STRUCT: Readonly<Record<Kind, () => any>> = {
  pg: () => S('CreateClusterParameterGroupMessage'),
  sng: () => S('CreateClusterSubnetGroupMessage'),
  ss: () => S('CreateSnapshotScheduleMessage'),
  cluster: () => S('CreateClusterMessage'),
  snap: () => S('CreateClusterSnapshotMessage'),
  ul: () => S('CreateUsageLimitMessage'),
  es: () => S('CreateEventSubscriptionMessage'),
  sa: () => S('CreateScheduledActionMessage'),
  ea: () => S('CreateEndpointAccessMessage'),
  ns: () => SS_('CreateNamespaceRequest'),
  wg: () => SS_('CreateWorkgroupRequest'),
};

/**
 * API の項目で、CloudFormation のテンプレートからは書けないもの（CloudFormation のスキーマに無い、または読み取り専用）。
 * 2026-12-16 にスキーマと SDK のモデルを突き合わせた結果。
 */
export const API_ONLY: Readonly<Record<Kind, readonly string[]>> = {
  cluster: ['AdditionalInfo', 'SnapshotScheduleIdentifier', 'DefaultIamRoleArn', 'LoadSampleData', 'IpAddressType', 'RedshiftIdcApplicationArn', 'CatalogName',
    'ExtraComputeForAutomaticOptimization', 'IdentityConfiguration'],
  sng: ['ClusterSubnetGroupName'],
  ss: ['DryRun', 'NextInvocations'],
  pg: [], snap: [], ul: [], es: [], sa: [], ea: [],
  ns: ['IdentityConfiguration'],
  wg: ['IpAddressType', 'ExtraComputeForAutomaticOptimization'],
};

/** CloudFormation にしかなく、別の API（復元・リサイズ・ポリシー・キーのローテーション）を叩く項目。写さずに MapperError。 */
export const CFN_UNMAPPED: Readonly<Record<Kind, readonly string[]>> = {
  cluster: ['RevisionTarget', 'Endpoint', 'NamespaceResourcePolicy', 'OwnerAccount', 'SnapshotClusterIdentifier', 'ResourceAction',
    'AvailabilityZoneRelocationStatus', 'SnapshotIdentifier', 'RotateEncryptionKey', 'Classic'],
  ns: ['NamespaceResourcePolicy'],
  wg: ['SnapshotArn', 'SnapshotName', 'SnapshotOwnerAccount', 'RecoveryPointId', 'Workgroup'],
  pg: [], sng: [], ss: [], snap: [], ul: [], es: [], sa: [], ea: [],
};

/** CloudFormation にしか無く、削除のふるまいだけを決める項目（作成の入力ではないので落とす）。 */
const CFN_DROP: Readonly<Record<Kind, readonly string[]>> = {
  ns: ['FinalSnapshotName', 'FinalSnapshotRetentionPeriod'],
  pg: [], sng: [], ss: [], cluster: [], snap: [], ul: [], es: [], sa: [], ea: [], wg: [],
};

// ---------------------------------------------------------------- mapper

export interface FollowUp { readonly op: 'parameters' | 'maintenance' | 'logging' | 'snapshotCopy' | 'nsSnapshotCopy'; readonly input: Record<string, unknown> }

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** 作成の入力。 */
  readonly input: Record<string, unknown>;
  /** 作成のあとの呼び出し（CloudFormation のハンドラーが続けて叩くもの）。 */
  readonly after?: FollowUp[];
}

export interface Prereq { readonly logicalId: string; readonly type: string; readonly input: Record<string, unknown> }

export interface RedshiftApiInput {
  /** エミュレータに先に作るもの（VPC、サブネット、セキュリティグループ、EIP、ロール、トピック、トピックポリシーの順）。 */
  readonly prereqs: Prereq[];
  /** 作る順（種類の順、同じ種類の中は論理 ID 順）。 */
  readonly calls: ResourceCall[];
}

const CLUSTER_MAINTENANCE = ['DeferMaintenance', 'DeferMaintenanceStartTime', 'DeferMaintenanceEndTime', 'DeferMaintenanceDuration'];
const CLUSTER_COPY = ['DestinationRegion', 'SnapshotCopyRetentionPeriod', 'SnapshotCopyGrantName', 'SnapshotCopyManual'];

function mapParameters(v: unknown, where: string): FollowUp[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  const params = v.map((p, i) => {
    if (!isObj(p)) throw new MapperError(`${where}[${i}]: not an object`);
    const unknown = Object.keys(p).filter((k) => k !== 'ParameterName' && k !== 'ParameterValue');
    if (unknown.length) throw new MapperError(`unhandled fields in ${where}[${i}]: ${unknown.sort().join(', ')}`);
    return { ParameterName: toShape(p.ParameterName, 0, `${where}[${i}].ParameterName`), ParameterValue: toShape(p.ParameterValue, 0, `${where}[${i}].ParameterValue`) };
  });
  const out: FollowUp[] = [];
  for (let i = 0; i < params.length; i += 20) out.push({ op: 'parameters', input: { Parameters: params.slice(i, i + 20) } });
  return out;
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const raw = props === undefined ? {} : props;
  if (!isObj(raw)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  // API にしか無い綴りと、別の API を叩く CloudFormation の項目は写さない
  const refused = Object.keys(raw).filter((k) => API_ONLY[kind].includes(k) || API_ONLY[kind].includes(lowerFirst(k)) || CFN_UNMAPPED[kind].includes(k)
    || (SERVERLESS.has(kind) && k === lowerFirst(k)));
  if (refused.length) throw new MapperError(`unhandled fields in ${where}: ${refused.sort().join(', ')}`);
  const p = resolveValue(raw, resources, where) as Record<string, any>;
  for (const k of CFN_DROP[kind]) delete p[k];
  const after: FollowUp[] = [];
  let input: Record<string, unknown>;
  switch (kind) {
    case 'pg': {
      const { Parameters, ...rest } = p;
      input = toShape(rest, STRUCT.pg(), where) as Record<string, unknown>;
      if (Parameters !== undefined) after.push(...mapParameters(Parameters, `${where}.Parameters`));
      break;
    }
    case 'cluster': {
      const rest: Record<string, any> = {};
      const maint: Record<string, any> = {};
      const copy: Record<string, any> = {};
      let logging: unknown;
      for (const [k, x] of Object.entries(p)) {
        if (CLUSTER_MAINTENANCE.includes(k)) maint[k] = x;
        else if (CLUSTER_COPY.includes(k)) copy[k] = x;
        else if (k === 'LoggingProperties') logging = x;
        else rest[k] = x;
      }
      input = toShape(rest, STRUCT.cluster(), where) as Record<string, unknown>;
      if (Object.keys(maint).length) {
        after.push({ op: 'maintenance', input: toShape(maint, S('ModifyClusterMaintenanceMessage'), where) as Record<string, unknown> });
      }
      if (logging !== undefined) {
        if (!isObj(logging)) throw new MapperError(`${where}.LoggingProperties: not an object`);
        after.push({ op: 'logging', input: toShape(logging, S('EnableLoggingMessage'), `${where}.LoggingProperties`) as Record<string, unknown> });
      }
      if (Object.keys(copy).length) {
        // CloudFormation の SnapshotCopyManual: true は保持期間を手動スナップショットの方に効かせる
        const c: Record<string, unknown> = {};
        if (copy.DestinationRegion !== undefined) c.DestinationRegion = copy.DestinationRegion;
        if (copy.SnapshotCopyGrantName !== undefined) c.SnapshotCopyGrantName = copy.SnapshotCopyGrantName;
        const manual = copy.SnapshotCopyManual === undefined ? false : toShape(copy.SnapshotCopyManual, 2, `${where}.SnapshotCopyManual`);
        if (copy.SnapshotCopyRetentionPeriod !== undefined) c[manual ? 'ManualSnapshotRetentionPeriod' : 'RetentionPeriod'] = copy.SnapshotCopyRetentionPeriod;
        if (c.DestinationRegion === undefined) throw new MapperError(`${where}: snapshot copy settings without DestinationRegion are not sent by the handler`);
        after.push({ op: 'snapshotCopy', input: toShape(c, S('EnableSnapshotCopyMessage'), where) as Record<string, unknown> });
      }
      break;
    }
    case 'ns': {
      const { SnapshotCopyConfigurations, ...rest } = p;
      input = toShape(rest, STRUCT.ns(), where) as Record<string, unknown>;
      if (SnapshotCopyConfigurations !== undefined) {
        if (!Array.isArray(SnapshotCopyConfigurations)) throw new MapperError(`${where}.SnapshotCopyConfigurations: not a list`);
        SnapshotCopyConfigurations.forEach((c, i) => {
          after.push({ op: 'nsSnapshotCopy', input: toShape(c, SS_('CreateSnapshotCopyConfigurationRequest'), `${where}.SnapshotCopyConfigurations[${i}]`) as Record<string, unknown> });
        });
      }
      break;
    }
    default: input = toShape(p, STRUCT[kind](), where) as Record<string, unknown>; break;
  }
  const nf = NAME_FIELD[kind];
  // 名前は API では必須。CloudFormation は書かれていなければ生成する
  if (nf !== undefined && input[nf] === undefined) input[nf] = nameToken(logicalId);
  return { logicalId, kind, input, ...(after.length ? { after } : {}) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'UpdatePolicy', 'Condition'];
const STAND_IN_TYPES = new Set([KEY, QUEUE, QUEUE_POLICY, SUBSCRIPTION]);  // KEY は共有キーのトークンで解決する
/** 前提として作るリソースが受け付ける項目（それ以外は MapperError）。 */
const PREREQ_FIELDS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['CidrBlock', 'Tags', 'EnableDnsHostnames', 'EnableDnsSupport'],
  [SUBNET]: ['VpcId', 'CidrBlock', 'AvailabilityZone', 'Tags', 'MapPublicIpOnLaunch'],
  [SG]: ['GroupDescription', 'GroupName', 'VpcId', 'Tags'],
  [EIP]: ['Domain', 'Tags'],
  [ROLE]: ['AssumeRolePolicyDocument', 'Policies', 'ManagedPolicyArns', 'RoleName', 'Path', 'Description', 'Tags', 'MaxSessionDuration'],
  [TOPIC]: ['TopicName', 'KmsMasterKeyId', 'DisplayName', 'Tags'],
  [TOPIC_POLICY]: ['Topics', 'PolicyDocument'],
};
const PREREQ_ORDER = [VPC, SUBNET, SG, EIP, ROLE, TOPIC, TOPIC_POLICY];

function mapPrereq(type: string, props: unknown, logicalId: string, resources: Record<string, any>): Prereq {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const unknown = Object.keys(p).filter((k) => !PREREQ_FIELDS[type].includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${logicalId}.Properties: ${unknown.sort().join(', ')}`);
  const r = resolveValue(p, resources, `${logicalId}.Properties`) as Record<string, any>;
  const { Tags: _t, EnableDnsHostnames: _h, EnableDnsSupport: _s, MapPublicIpOnLaunch: _m, ...input } = r;
  return { logicalId, type, input };
}

export function toApiInput(template: any): RedshiftApiInput {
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
  if (!calls.length) throw new MapperError('no AWS::Redshift / AWS::RedshiftServerless resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  prereqs.sort((a, b) => PREREQ_ORDER.indexOf(a.type) - PREREQ_ORDER.indexOf(b.type) || a.logicalId.localeCompare(b.logicalId));
  return { prereqs, calls };
}

// ---------------------------------------------------------------- names

/**
 * 書かれた名前の英字と数字を、同じ種類（大文字・小文字・数字）の乱数の文字に替える。長さとほかの文字は残す。
 * `default` の綴り（`default.redshift-1.0` などの既定のパラメータグループ、既定のサブネットグループ）は残す。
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
export function nameMap(input: RedshiftApiInput): Map<string, string> {
  const m = new Map<string, string>();
  const hex = randomBytes(4).toString('hex');
  for (const c of input.calls) {
    const nf = NAME_FIELD[c.kind];
    const n = nf === undefined ? undefined : c.input[nf];
    if (typeof n !== 'string' || n.includes('${cdkpf:') || m.has(n.toLowerCase())) continue;
    m.set(n.toLowerCase(), n === nameToken(c.logicalId) ? `cdkpf-${c.logicalId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 14)}-${hex}` : rerandomize(n));
  }
  return m;
}

/** 名前を置き換えない項目（ユーザー名・パスワード・説明・DB 名は名前と同じ綴りでも名前ではない）。 */
const NOT_NAMES = new Set(['MasterUsername', 'MasterUserPassword', 'DBName', 'Description', 'ScheduledActionDescription', 'ScheduleDescription', 'adminUsername',
  'adminUserPassword', 'dbName', 'NodeType', 'ClusterType', 'ParameterValue', 'ParameterName', 'ParameterGroupFamily']);

/** トークンと名前を実際の値に置き換える。名前は文字列の値がまるごと一致したときだけ替える。 */
export function replaceTokens<T>(v: T, refs: Record<string, string>, arns: Record<string, string>, names: Map<string, string>): T {
  const walk = (x: unknown, key?: string): unknown => {
    if (x instanceof Date) return x;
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
const sameAll = (...ks: string[]): Record<string, Getter> => Object.fromEntries(ks.map((k) => [k, same(k)]));
const ECHO: Readonly<Record<Kind, Readonly<Record<string, Getter>>>> = {
  cluster: {
    ...sameAll('ClusterIdentifier', 'NodeType', 'MasterUsername', 'DBName', 'AutomatedSnapshotRetentionPeriod', 'ManualSnapshotRetentionPeriod', 'ClusterVersion',
      'AllowVersionUpgrade', 'NumberOfNodes', 'PubliclyAccessible', 'Encrypted', 'EnhancedVpcRouting', 'PreferredMaintenanceWindow', 'MaintenanceTrackName',
      'AvailabilityZone', 'ClusterSubnetGroupName', 'KmsKeyId'),
    Port: (g) => g?.Endpoint?.Port,
    MultiAZ: (g) => (g?.MultiAZ === undefined ? undefined : String(g.MultiAZ).toLowerCase() === 'enabled'),
    VpcSecurityGroupIds: (g) => g?.VpcSecurityGroups?.map((x: any) => x.VpcSecurityGroupId),
    IamRoles: (g) => g?.IamRoles?.map((x: any) => x.IamRoleArn),
    ClusterParameterGroupName: (g) => g?.ClusterParameterGroups?.[0]?.ParameterGroupName,
  },
  pg: sameAll('ParameterGroupName', 'ParameterGroupFamily', 'Description'),
  sng: { ClusterSubnetGroupName: same('ClusterSubnetGroupName'), Description: same('Description'), SubnetIds: (g) => g?.Subnets?.map((s: any) => s.SubnetIdentifier) },
  ss: sameAll('ScheduleIdentifier', 'ScheduleDefinitions', 'ScheduleDescription'),
  snap: sameAll('SnapshotIdentifier', 'ClusterIdentifier', 'ManualSnapshotRetentionPeriod'),
  ul: sameAll('ClusterIdentifier', 'FeatureType', 'LimitType', 'Amount', 'Period', 'BreachAction'),
  es: {
    ...sameAll('SnsTopicArn', 'SourceType', 'Severity', 'Enabled'),
    SubscriptionName: same('CustSubscriptionId'),
    SourceIds: same('SourceIdsList'),
    EventCategories: same('EventCategoriesList'),
  },
  sa: sameAll('ScheduledActionName', 'TargetAction', 'Schedule', 'IamRole', 'ScheduledActionDescription', 'StartTime', 'EndTime'),
  ea: { ...sameAll('EndpointName', 'ClusterIdentifier', 'SubnetGroupName', 'ResourceOwner'), VpcSecurityGroupIds: (g) => g?.VpcSecurityGroups?.map((x: any) => x.VpcSecurityGroupId) },
  ns: sameAll('namespaceName', 'adminUsername', 'dbName', 'kmsKeyId', 'defaultIamRoleArn', 'iamRoles', 'logExports'),
  wg: sameAll('workgroupName', 'namespaceName', 'baseCapacity', 'maxCapacity', 'enhancedVpcRouting', 'publiclyAccessible', 'subnetIds', 'securityGroupIds',
    'pricePerformanceTarget', 'trackName'),
};
/** 大文字小文字を無視して比べる項目（Redshift は識別子を小文字にして返す）。 */
const CASELESS = new Set(['ClusterIdentifier', 'ParameterGroupName', 'ClusterSubnetGroupName', 'ScheduleIdentifier', 'SnapshotIdentifier', 'SubscriptionName',
  'EndpointName', 'ClusterParameterGroupName', 'SubnetGroupName', 'MasterUsername', 'DBName', 'PreferredMaintenanceWindow', 'ParameterGroupFamily', 'dbName',
  'adminUsername', 'SourceType', 'Severity', 'FeatureType', 'LimitType', 'Period', 'BreachAction', 'NodeType']);
/** 順序を問わない（集合として返る）項目。 */
const UNORDERED = new Set(['SubnetIds', 'subnetIds', 'securityGroupIds', 'VpcSecurityGroupIds', 'IamRoles', 'iamRoles', 'logExports', 'SourceIds', 'EventCategories',
  'ScheduleDefinitions']);

function sameValue(k: string, sent: unknown, got: unknown): boolean {
  const c = (x: unknown) => JSON.stringify(canonicalJson(x));
  if (sent instanceof Date || got instanceof Date) return c(sent) === c(got);
  if (CASELESS.has(k) && typeof sent === 'string' && typeof got === 'string') return sent.toLowerCase() === got.toLowerCase();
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

interface Clients {
  readonly rs: RedshiftClient; readonly rss: RedshiftServerlessClient; readonly ec2: EC2Client; readonly iam: IAMClient; readonly sns: SNSClient;
  readonly kms: KMSClient;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      rs: new RedshiftClient(clientConfig(conn)), rss: new RedshiftServerlessClient(clientConfig(conn)), ec2: new EC2Client(clientConfig(conn)),
      iam: new IAMClient(clientConfig(conn)), sns: new SNSClient(clientConfig(conn)), kms: new KMSClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sharedKeys = new WeakMap<EmulatorConnection, Promise<{ id: string; arn: string }>>();
/** 接続ごとに 1 つの KMS キー（消さない。エミュレータの再起動で消える）。 */
function sharedKey(conn: EmulatorConnection, cs: Clients): Promise<{ id: string; arn: string }> {
  let k = sharedKeys.get(conn);
  if (!k) {
    k = cs.kms.send(new CreateKeyCommand({ Description: 'cdkpf redshift emulator sweep' }))
      .then((r) => ({ id: String(r.KeyMetadata?.KeyId), arn: String(r.KeyMetadata?.Arn) }));
    k.catch(() => sharedKeys.delete(conn));
    sharedKeys.set(conn, k);
  }
  return k;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const notFound = (e: any) => /NotFound|ResourceNotFound/.test(String(e?.name ?? e?.Code ?? ''));

async function describe(cs: Clients, kind: Kind, name: string): Promise<any> {
  const { rs, rss } = cs;
  switch (kind) {
    case 'cluster': return (await rs.send(new DescribeClustersCommand({ ClusterIdentifier: name }))).Clusters?.[0];
    case 'pg': return (await rs.send(new DescribeClusterParameterGroupsCommand({ ParameterGroupName: name }))).ParameterGroups?.[0];
    case 'sng': return (await rs.send(new DescribeClusterSubnetGroupsCommand({ ClusterSubnetGroupName: name }))).ClusterSubnetGroups?.[0];
    case 'ss': return (await rs.send(new DescribeSnapshotSchedulesCommand({ ScheduleIdentifier: name }))).SnapshotSchedules?.[0];
    case 'snap': return (await rs.send(new DescribeClusterSnapshotsCommand({ SnapshotIdentifier: name }))).Snapshots?.[0];
    case 'ul': return (await rs.send(new DescribeUsageLimitsCommand({ UsageLimitId: name }))).UsageLimits?.[0];
    case 'es': return (await rs.send(new DescribeEventSubscriptionsCommand({ SubscriptionName: name }))).EventSubscriptionsList?.[0];
    case 'sa': return (await rs.send(new DescribeScheduledActionsCommand({ ScheduledActionName: name }))).ScheduledActions?.[0];
    case 'ea': return (await rs.send(new DescribeEndpointAccessCommand({ EndpointName: name }))).EndpointAccessList?.[0];
    case 'ns': return (await rss.send(new GetNamespaceCommand({ namespaceName: name }))).namespace;
    default: return (await rss.send(new GetWorkgroupCommand({ workgroupName: name }))).workgroup;
  }
}

const statusOf = (kind: Kind, got: any): string | undefined => {
  const s = kind === 'cluster' ? got?.ClusterStatus : kind === 'ea' ? got?.EndpointStatus : got?.Status ?? got?.status;
  return typeof s === 'string' ? s.toLowerCase() : undefined;
};
const SETTLES = new Set<Kind>(['cluster', 'snap', 'ea', 'ns', 'wg']);
const TRANSITIONAL = new Set(['creating', 'modifying', 'rebooting', 'resizing', 'renaming', 'deleting', 'final-snapshot', 'prep-for-resize', 'updating-hsm']);
const DONE = new Set(['available', 'active']);

/** available / active（またはそれ以外の終わりの状態）になるまで待つ。CloudFormation は待つ。 */
async function settle(cs: Clients, kind: Kind, name: string): Promise<{ status?: string; got?: any }> {
  for (let i = 0; i < 300; i++) {
    const got = await describe(cs, kind, name);
    const status = statusOf(kind, got);
    if (status === undefined || !TRANSITIONAL.has(status)) return { status, got };
    await sleep(200);
  }
  return { status: 'creating' };
}

/** 消して、消えるまで待つ（残すとエミュレータの上限と、参照する側の削除の失敗で後の変異体が偽の疑いになる）。 */
async function remove(cs: Clients, kind: Kind, name: string): Promise<void> {
  const { rs, rss } = cs;
  if (SETTLES.has(kind)) await settle(cs, kind, name).catch(() => undefined);
  const del = async () => {
    switch (kind) {
      case 'cluster': return rs.send(new DeleteClusterCommand({ ClusterIdentifier: name, SkipFinalClusterSnapshot: true }));
      case 'pg': return rs.send(new DeleteClusterParameterGroupCommand({ ParameterGroupName: name }));
      case 'sng': return rs.send(new DeleteClusterSubnetGroupCommand({ ClusterSubnetGroupName: name }));
      case 'ss': return rs.send(new DeleteSnapshotScheduleCommand({ ScheduleIdentifier: name }));
      case 'snap': return rs.send(new DeleteClusterSnapshotCommand({ SnapshotIdentifier: name }));
      case 'ul': return rs.send(new DeleteUsageLimitCommand({ UsageLimitId: name }));
      case 'es': return rs.send(new DeleteEventSubscriptionCommand({ SubscriptionName: name }));
      case 'sa': return rs.send(new DeleteScheduledActionCommand({ ScheduledActionName: name }));
      case 'ea': return rs.send(new DeleteEndpointAccessCommand({ EndpointName: name }));
      case 'ns': return rss.send(new DeleteNamespaceCommand({ namespaceName: name }));
      default: return rss.send(new DeleteWorkgroupCommand({ workgroupName: name }));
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
      const got = await describe(cs, kind, name);
      if (got === undefined) return;
    } catch (e) {
      if (notFound(e)) return;
    }
    await sleep(200);
  }
}

/** 作る。答えから Ref の値（使用制限の UsageLimitId、ワークグループ / 名前空間の ARN）を返す。 */
async function create(cs: Clients, kind: Kind, input: Record<string, unknown>): Promise<{ ref?: string; arn?: string }> {
  const { rs, rss } = cs;
  const i = input as any;
  switch (kind) {
    case 'cluster': await rs.send(new CreateClusterCommand(i)); return {};
    case 'pg': await rs.send(new CreateClusterParameterGroupCommand(i)); return {};
    case 'sng': await rs.send(new CreateClusterSubnetGroupCommand(i)); return {};
    case 'ss': await rs.send(new CreateSnapshotScheduleCommand(i)); return {};
    case 'snap': await rs.send(new CreateClusterSnapshotCommand(i)); return {};
    case 'ul': return { ref: (await rs.send(new CreateUsageLimitCommand(i))).UsageLimitId };
    case 'es': await rs.send(new CreateEventSubscriptionCommand(i)); return {};
    case 'sa': await rs.send(new CreateScheduledActionCommand(i)); return {};
    case 'ea': await rs.send(new CreateEndpointAccessCommand(i)); return {};
    case 'ns': return { arn: (await rss.send(new CreateNamespaceCommand(i))).namespace?.namespaceArn };
    default: return { arn: (await rss.send(new CreateWorkgroupCommand(i))).workgroup?.workgroupArn };
  }
}

async function afterCall(cs: Clients, name: string, x: FollowUp): Promise<void> {
  const i = x.input as any;
  switch (x.op) {
    case 'parameters': await cs.rs.send(new ModifyClusterParameterGroupCommand({ ParameterGroupName: name, ...i })); return;
    case 'maintenance': await cs.rs.send(new ModifyClusterMaintenanceCommand({ ClusterIdentifier: name, ...i })); return;
    case 'logging': await cs.rs.send(new EnableLoggingCommand({ ClusterIdentifier: name, ...i })); return;
    case 'snapshotCopy': await cs.rs.send(new EnableSnapshotCopyCommand({ ClusterIdentifier: name, ...i })); return;
    default: await cs.rss.send(new CreateSnapshotCopyConfigurationCommand({ namespaceName: name, ...i }));
  }
}

/** パラメータの往復（DescribeClusterParameters の Source=user）。 */
async function parameterRoundTrip(cs: Clients, name: string, after: FollowUp[], at: string): Promise<string[]> {
  const sent = after.filter((x) => x.op === 'parameters').flatMap((x) => x.input.Parameters as { ParameterName: string; ParameterValue: string }[]);
  if (!sent.length) return [];
  const got = (await cs.rs.send(new DescribeClusterParametersCommand({ ParameterGroupName: name, Source: 'user' }))).Parameters ?? [];
  const byName = new Map(got.map((p) => [p.ParameterName, p.ParameterValue]));
  return sent.filter((p) => byName.get(p.ParameterName) !== p.ParameterValue)
    .map((p) => `${at}Parameters.${p.ParameterName}: submitted ${JSON.stringify(p.ParameterValue)} != returned ${JSON.stringify(byName.get(p.ParameterName))}`);
}

const jsonDoc = (v: unknown): string => (typeof v === 'string' ? v : JSON.stringify(v));

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: RedshiftApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const { ec2, iam, sns } = cs;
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
    if (/AlreadyExists|Conflict/.test(se.code)) return fail(`${stage} (name taken)`, e);
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const names = nameMap(input);
  const refs: Record<string, string> = {};
  const arns: Record<string, string> = {};
  const hex = randomBytes(4).toString('hex');
  if (JSON.stringify(input).includes(SHARED_KEY)) {
    try {
      const k = await sharedKey(conn, cs);
      refs[SHARED_KEY] = k.id;
      arns[SHARED_KEY] = k.arn;
    } catch (e) {
      return fail('shared kms key', e);
    }
  }
  try {
    // 前提（EC2、IAM、SNS）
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
        } else if (p.type === EIP) {
          const r = await ec2.send(new AllocateAddressCommand({ Domain: 'vpc' }));
          const alloc = String(r.AllocationId);
          cleanup.push(() => ec2.send(new ReleaseAddressCommand({ AllocationId: alloc })));
          refs[p.logicalId] = String(r.PublicIp);
          arns[p.logicalId] = alloc;
        } else if (p.type === ROLE) {
          const name = `cdkpf-${p.logicalId.slice(0, 20)}-${hex}`;
          const r = await iam.send(new CreateRoleCommand({
            RoleName: name, AssumeRolePolicyDocument: jsonDoc(send.AssumeRolePolicyDocument), ...(send.Path ? { Path: send.Path } : {}),
          }));
          const policies: string[] = [];
          const managed: string[] = [];
          cleanup.push(async () => {
            for (const n of policies) await iam.send(new DeleteRolePolicyCommand({ RoleName: name, PolicyName: n })).catch(() => undefined);
            for (const a of managed) await iam.send(new DetachRolePolicyCommand({ RoleName: name, PolicyArn: a })).catch(() => undefined);
            return iam.send(new DeleteRoleCommand({ RoleName: name }));
          });
          for (const pol of Array.isArray(send.Policies) ? send.Policies : []) {
            await iam.send(new PutRolePolicyCommand({ RoleName: name, PolicyName: String(pol.PolicyName), PolicyDocument: jsonDoc(pol.PolicyDocument) }));
            policies.push(String(pol.PolicyName));
          }
          for (const a of Array.isArray(send.ManagedPolicyArns) ? send.ManagedPolicyArns : []) {
            await iam.send(new AttachRolePolicyCommand({ RoleName: name, PolicyArn: String(a) }));
            managed.push(String(a));
          }
          refs[p.logicalId] = name;
          arns[p.logicalId] = String(r.Role?.Arn);
        } else if (p.type === TOPIC) {
          const attrs: Record<string, string> = {};
          if (send.KmsMasterKeyId !== undefined) attrs.KmsMasterKeyId = String(send.KmsMasterKeyId);
          if (send.DisplayName !== undefined) attrs.DisplayName = String(send.DisplayName);
          const arn = String((await sns.send(new CreateTopicCommand({ Name: `cdkpf-${p.logicalId.slice(0, 20)}-${hex}`, Attributes: attrs }))).TopicArn);
          cleanup.push(() => sns.send(new DeleteTopicCommand({ TopicArn: arn })));
          refs[p.logicalId] = arn;
        } else {
          for (const t of Array.isArray(send.Topics) ? send.Topics : []) {
            await sns.send(new SetTopicAttributesCommand({ TopicArn: String(t), AttributeName: 'Policy', AttributeValue: jsonDoc(send.PolicyDocument) }));
          }
        }
      } catch (e) {
        return fail(`prereq ${p.type} ${p.logicalId}`, e);
      }
    }
    const created: { call: ResourceCall; name: string; send: Record<string, unknown>; after: FollowUp[] }[] = [];
    for (const r of input.calls) {
      let send: Record<string, unknown>;
      let after: FollowUp[];
      try {
        send = replaceTokens(r.input, refs, arns, names);
        after = r.after ? replaceTokens(r.after, refs, arns, names) : [];
      } catch (e) {
        return fail('tokens', e);
      }
      const nf = NAME_FIELD[r.kind];
      let made: { ref?: string; arn?: string };
      try {
        made = await create(cs, r.kind, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      const name = nf === undefined ? String(made.ref) : String(send[nf]);
      cleanup.push(() => remove(cs, r.kind, name));
      refs[r.logicalId] = name;
      if (made.arn !== undefined) arns[r.logicalId] = made.arn;
      if (SETTLES.has(r.kind)) {
        let s: { status?: string; got?: any };
        try {
          s = await settle(cs, r.kind, name);
        } catch (e) {
          return fail('describe', e);
        }
        if (s.status === undefined || !DONE.has(s.status)) {
          if (s.status === 'creating') return { outcome: 'inconclusive', stage: 'settle', errorCode: 'creating', errorMessage: 'still creating after 60 s' };
          return { outcome: 'rejected', errorCode: `status:${s.status}`, errorMessage: String(s.status) };
        }
      }
      for (const x of after) {
        try {
          await afterCall(cs, name, x);
        } catch (e) {
          return reject(e, `follow-up ${x.op} ${r.logicalId}`);
        }
        if (r.kind === 'cluster') await settle(cs, 'cluster', name).catch(() => undefined);
      }
      created.push({ call: r, name, send, after });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        const got = await describe(cs, x.call.kind, x.name);
        mismatches.push(...roundTrip(x.call.kind, x.send, got, `${x.call.logicalId}.`));
        if (x.call.kind === 'pg') mismatches.push(...await parameterRoundTrip(cs, x.name, x.after, `${x.call.logicalId}.`));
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

const rsIds = (template: any): string[] => Object.keys(template?.Resources ?? {}).sort().filter((id) => KIND_OF[template.Resources[id]?.Type] !== undefined);

/**
 * 変異の対象にするリソース: pass と fail で同じ論理 ID・同じタイプなのにプロパティが違う最初の Redshift リソース、
 * 無ければ作る順で最後の Redshift リソース（クラスターに付くスケジュール・使用制限・スナップショットのほうがルールの対象）。
 */
export function targetOf(pass: any, fail?: any): string {
  const ids = rsIds(pass);
  if (!ids.length) throw new MapperError('no AWS::Redshift / AWS::RedshiftServerless resource');
  if (fail) {
    const diff = ids.find((id) => fail.Resources?.[id]?.Type === pass.Resources[id].Type
      && JSON.stringify(fail.Resources[id].Properties ?? {}) !== JSON.stringify(pass.Resources[id].Properties ?? {}));
    if (diff) return diff;
  }
  const order = (id: string) => KINDS.indexOf(KIND_OF[pass.Resources[id].Type]);
  return [...ids].sort((a, b) => order(b) - order(a) || a.localeCompare(b))[0];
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
  ClusterType: ['single-node', 'multi-node', 'Single-Node', 'single'],
  NodeType: ['ra3.large', 'ra3.xlplus', 'ra3.4xlarge', 'ra3.16xlarge', 'dc2.large', 'dc2.8xlarge', 'ds2.xlarge', 'rg.4xlarge', 'RA3.large', 'ra3.medium'],
  ClusterVersion: ['1.0', '2.0', '1', '1.0.0'],
  MaintenanceTrackName: ['current', 'trailing', 'preview', 'Current'],
  AquaConfigurationStatus: ['enabled', 'disabled', 'auto', 'Auto'],
  ParameterGroupFamily: ['redshift-1.0', 'redshift-2.0', 'Redshift-1.0'],
  SourceType: ['cluster', 'cluster-parameter-group', 'cluster-security-group', 'cluster-snapshot', 'scheduled-action', 'Cluster', 'namespace'],
  Severity: ['ERROR', 'INFO', 'error', 'WARNING'],
  FeatureType: ['spectrum', 'concurrency-scaling', 'cross-region-datasharing', 'extra-compute-for-automatic-optimization', 'Spectrum'],
  LimitType: ['time', 'data-scanned', 'Time'],
  Period: ['daily', 'weekly', 'monthly', 'Daily', 'yearly'],
  BreachAction: ['log', 'emit-metric', 'disable', 'Log'],
  LogDestinationType: ['s3', 'cloudwatch', 'S3'],
  LogExports: ['connectionlog', 'useractivitylog', 'userlog', 'querylog'],
  Status: ['ENABLED', 'DISABLED', 'enabled'],
  Level: [1, 25, 50, 75, 100, 0, 10, 101],
  TrackName: ['current', 'trailing', 'Current'],
};

const WINDOWS: Record<string, string[]> = {
  PreferredMaintenanceWindow: ['sun:05:00-sun:05:30', 'sun:05:00-sun:05:29', 'sat:23:30-sun:00:00', 'Sun:05:00-Sun:06:00', 'xyz:05:00-sun:06:00', '05:00-06:00',
    'mon:05:00-sun:06:00', ''],
  Schedule: ['cron(0 10 ? * MON *)', 'cron(0 10 * * ? *)', 'cron(0 10 * * *)', 'at(2031-01-01T00:00:00)', 'at(2031-01-01T00:00)', 'rate(1 day)', '0 10 ? * MON *',
    'cron(0 10 ? * MON)', ''],
  StartTime: ['2031-01-01T00:00:00Z', '2031-01-09T00:00:00Z', '2031-01-10T00:00:00Z', '2020-01-01T00:00:00Z'],
  EndTime: ['2031-01-01T00:00:00Z', '2031-01-09T00:00:00Z', '2030-12-31T23:59:59Z', '2020-01-01T00:00:00Z'],
  DeferMaintenanceStartTime: ['2031-01-01T00:00:00Z', '2020-01-01T00:00:00Z'],
  DeferMaintenanceEndTime: ['2031-01-31T00:00:00Z', '2031-03-02T00:00:00Z', '2031-03-03T00:00:00Z', '2020-01-01T00:00:00Z'],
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

const NAMES = ['a'.repeat(63), 'a'.repeat(64), 'a'.repeat(255), 'a'.repeat(256), 'a--b', 'a-', '1a', 'a b', 'a_b', 'A-B9', 'default', ''];
const NAME_KEYS = ['ClusterIdentifier', 'ParameterGroupName', 'ScheduleIdentifier', 'SnapshotIdentifier', 'SubscriptionName', 'ScheduledActionName', 'EndpointName',
  'NamespaceName', 'WorkgroupName'];
const PASSWORDS = ['Pf66bench', 'Pf66benc', 'Pf66ben', 'pf66bench1', 'PF66BENCH1', 'Pfbenchxx', 'Pf66 bench1', 'Pf66/bench1', 'Pf66@bench1', 'Pf66"bench1',
  "Pf66'bench1", 'Pf66\\bench1', 'Pf66%bench1', `Pf66${'a'.repeat(60)}`, `Pf66${'a'.repeat(61)}`];
const USERNAMES = ['pfadmin', 'PUBLIC', 'public', 'Pfadmin', '1admin', 'pf admin', 'pf_admin', 'a'.repeat(127), 'a'.repeat(128), 'rdsdb', 'admin', ''];
const DB_NAMES = ['dev', 'Dev', '1dev', 'dev_1', 'dev db', 'a'.repeat(63), 'a'.repeat(64), 'padb_harvest', 'template0', ''];

/** 名前・パスワード・ユーザー名・DB 名の文字種と長さの両側。 */
function* gNames(base: P): Gen {
  for (const k of NAME_KEYS) if (k in base && !intrinsic(base[k])) for (const n of NAMES) yield ['name', { ...clone(base), [k]: n }];
  for (const k of ['MasterUserPassword', 'AdminUserPassword']) if (k in base && !intrinsic(base[k])) for (const n of PASSWORDS) if (n !== base[k]) yield ['password', { ...clone(base), [k]: n }];
  for (const k of ['MasterUsername', 'AdminUsername']) if (k in base && !intrinsic(base[k])) for (const n of USERNAMES) if (n !== base[k]) yield ['user-name', { ...clone(base), [k]: n }];
  for (const k of ['DBName', 'DbName']) if (k in base && !intrinsic(base[k])) for (const n of DB_NAMES) if (n !== base[k]) yield ['db-name', { ...clone(base), [k]: n }];
}

/** 項目を足す（pass に無いものを、よくある値で）。 */
const KMS_ARN = arnToken(SHARED_KEY);
const ADDITIONS: Readonly<Record<Kind, Readonly<Record<string, unknown>>>> = {
  cluster: {
    Port: 5439, NumberOfNodes: 2, AutomatedSnapshotRetentionPeriod: 0, ManualSnapshotRetentionPeriod: 3653, Encrypted: true, KmsKeyId: KMS_ARN, PubliclyAccessible: true,
    EnhancedVpcRouting: true, MultiAZ: true, AvailabilityZone: 'us-east-1a', AvailabilityZoneRelocation: true, AllowVersionUpgrade: false, ClusterVersion: '1.0',
    MaintenanceTrackName: 'trailing', PreferredMaintenanceWindow: 'sun:05:00-sun:05:30', ManageMasterPassword: true, MasterPasswordSecretKmsKeyId: KMS_ARN,
    HsmClientCertificateIdentifier: 'cdkpf-hsm-cert', HsmConfigurationIdentifier: 'cdkpf-hsm-config', ElasticIp: '203.0.113.10', AquaConfigurationStatus: 'auto',
    ClusterParameterGroupName: 'default.redshift-1.0', ClusterSubnetGroupName: 'default', DeferMaintenance: true, DeferMaintenanceDuration: 30,
    DeferMaintenanceStartTime: '2031-01-01T00:00:00Z', DeferMaintenanceEndTime: '2031-01-31T00:00:00Z',
    ClusterSecurityGroups: ['default'],
    LoggingProperties: { LogDestinationType: 'cloudwatch', LogExports: ['connectionlog'] }, DestinationRegion: 'us-west-2', SnapshotCopyRetentionPeriod: 7,
  },
  pg: { Parameters: [{ ParameterName: 'require_ssl', ParameterValue: 'true' }], Description: 'cdkpf' },
  sng: {},
  ss: { ScheduleDescription: 'cdkpf' },
  snap: { ManualSnapshotRetentionPeriod: 1 },
  ul: { Period: 'daily', BreachAction: 'log' },
  es: { SourceType: 'cluster', EventCategories: ['monitoring'], Severity: 'ERROR', Enabled: false },
  sa: { StartTime: '2031-01-01T00:00:00Z', EndTime: '2031-01-09T00:00:00Z', Enable: false, ScheduledActionDescription: 'cdkpf' },
  ea: {},
  ns: {
    AdminUsername: 'pfadmin', AdminUserPassword: 'Pf66bench1', ManageAdminPassword: true, AdminPasswordSecretKmsKeyId: KMS_ARN, KmsKeyId: KMS_ARN, DbName: 'dev',
    LogExports: ['userlog'], SnapshotCopyConfigurations: [{ DestinationRegion: 'us-west-2' }],
  },
  wg: {
    BaseCapacity: 8, MaxCapacity: 512, Port: 5439, PubliclyAccessible: true, EnhancedVpcRouting: true, PricePerformanceTarget: { Status: 'ENABLED', Level: 50 },
    ConfigParameters: [{ ParameterKey: 'max_query_execution_time', ParameterValue: '14400' }], TrackName: 'current',
  },
};

function* gAdditions(kind: Kind, base: P): Gen {
  for (const [k, v] of Object.entries(ADDITIONS[kind])) if (!(k in base)) yield ['added', { ...clone(base), [k]: clone(v) }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const redshift: ApiFamily = {
  name: 'redshift',
  resourceTypes: [CLUSTER, PG, SNG, SS, SNAP, UL, ES, SA, EA, NS, WG],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-redshift-') || id.startsWith('pf-redshiftserverless-')).sort(),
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
    for (const id of rsIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(rsIds(template).map((id) => [id, propsOf(template, id)])),
};
