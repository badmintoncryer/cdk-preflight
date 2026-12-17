/**
 * emulator-sweep の Amazon DocumentDB ファミリー（DB クラスター・DB インスタンス・クラスターパラメータグループ・
 * サブネットグループ・イベントサブスクリプション・グローバルクラスター）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの DocumentDB リソースを依存の順に API で作る:
 *   AWS::DocDB::DBClusterParameterGroup -> CreateDBClusterParameterGroup（Name -> DBClusterParameterGroupName、
 *                                          Family -> DBParameterGroupFamily）+ Parameters を 20 個ずつ
 *                                          ModifyDBClusterParameterGroup（ApplyMethod は静的・動的どちらにも通る pending-reboot）、
 *                                          DescribeDBClusterParameterGroups / DescribeDBClusterParameters（Source=user）で往復
 *   AWS::DocDB::DBSubnetGroup           -> CreateDBSubnetGroup、DescribeDBSubnetGroups で往復
 *   AWS::DocDB::GlobalCluster           -> CreateGlobalCluster（SourceDBClusterIdentifier があればそのクラスターのあと）、
 *                                          DescribeGlobalClusters で往復
 *   AWS::DocDB::DBCluster               -> CreateDBCluster（Engine は CloudFormation のハンドラーと同じく docdb を足す）、
 *                                          SourceDBClusterIdentifier があれば RestoreDBClusterToPointInTime（ソースのあと）、
 *                                          available まで待つ。DescribeDBClusters で往復
 *   AWS::DocDB::DBInstance              -> CreateDBInstance（Engine は docdb）、available まで待つ。DescribeDBInstances で往復
 *   AWS::DocDB::EventSubscription       -> CreateEventSubscription、DescribeEventSubscriptions で往復
 * 待つのは CloudFormation が待つから（creating のあと failed / incompatible-* になれば作成失敗なので拒否と数える）。
 * 名前の項目が無ければ CloudFormation と同じく生成する。書かれた名前は英字と数字を同じ種類の乱数の文字に替えて送る
 * （rds.ts の rerandomize。長さとほかの文字は残し、`default` の綴りは予約名の検査のために残す）。
 *
 * CloudFormation のレジストリスキーマ（aws-docdb-*.json）と SDK のモデル（@aws-sdk/client-docdb 3.1192.0 の
 * Create*Message$）を 2026-12-17 に突き合わせた。名前は同じで、違うのは RENAMES だけ。CloudFormation にしか無い項目のうち
 * 更新のふるまいだけを決めるもの（RotateMasterUserPassword、CertificateRotationRestart: CFN_ONLY）は落とす。
 * スナップショットからの復元（SnapshotIdentifier）は MapperError。スキーマに無い項目（Engine など API にしか無いもの）も、
 * 復元のときに復元の API に無い項目も MapperError。GlobalCluster の Tags（作成の API に無い）も MapperError。
 *
 * テンプレートのほかのリソース:
 *   AWS::EC2::VPC / Subnet / SecurityGroup -> エミュレータの EC2 に本当に作る（CreateDBSubnetGroup はサブネット ID の
 *     形と在るかを見る: `'subnet-1' is not an EC2 subnet id`、2026-12-17 に実測）
 *   AWS::SNS::Topic -> エミュレータの SNS に作る
 *   それ以外と Condition 付きのリソースは MapperError。
 *
 * 往復: Describe の出力は作成の入力と形が違う（パラメータグループ名 -> DBClusterParameterGroup、VpcSecurityGroupIds ->
 * VpcSecurityGroups[] など）。比べるのは ECHO の表にある項目だけ（パスワード、KMS キー、Tags は比べない）。
 * 識別子と時間帯は小文字で返るので大文字小文字を無視して比べる。
 */
import { createHash, randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency / bundledDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as docdbSdk from '@aws-sdk/client-docdb';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateDBClusterCommand, CreateDBClusterParameterGroupCommand, CreateDBInstanceCommand, CreateDBSubnetGroupCommand, CreateEventSubscriptionCommand,
  CreateGlobalClusterCommand, DeleteDBClusterCommand, DeleteDBClusterParameterGroupCommand, DeleteDBInstanceCommand, DeleteDBSubnetGroupCommand,
  DeleteEventSubscriptionCommand, DeleteGlobalClusterCommand, DescribeDBClusterParameterGroupsCommand, DescribeDBClusterParametersCommand,
  DescribeDBClustersCommand, DescribeDBInstancesCommand, DescribeDBSubnetGroupsCommand, DescribeEventSubscriptionsCommand, DescribeGlobalClustersCommand,
  DocDBClient, ModifyDBClusterCommand, ModifyDBClusterParameterGroupCommand, RemoveFromGlobalClusterCommand, RestoreDBClusterToPointInTimeCommand,
} from '@aws-sdk/client-docdb';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateSecurityGroupCommand, CreateSubnetCommand, CreateVpcCommand, DeleteSecurityGroupCommand, DeleteSubnetCommand, DeleteVpcCommand, EC2Client,
} from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTopicCommand, DeleteTopicCommand, SNSClient } from '@aws-sdk/client-sns';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';
import { rerandomize } from './rds';

// ---------------------------------------------------------------- constants

export const CLUSTER = 'AWS::DocDB::DBCluster';
export const INSTANCE = 'AWS::DocDB::DBInstance';
export const CPG = 'AWS::DocDB::DBClusterParameterGroup';
export const SNG = 'AWS::DocDB::DBSubnetGroup';
export const ES = 'AWS::DocDB::EventSubscription';
export const GLOBAL = 'AWS::DocDB::GlobalCluster';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const TOPIC = 'AWS::SNS::Topic';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];

export type Kind = 'cpg' | 'sng' | 'global' | 'cluster' | 'instance' | 'es';
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [CPG]: 'cpg', [SNG]: 'sng', [GLOBAL]: 'global', [CLUSTER]: 'cluster', [INSTANCE]: 'instance', [ES]: 'es',
};
/** 種類ごとの名前の項目（Ref が返す値）。 */
export const NAME_FIELD: Readonly<Record<Kind, string>> = {
  cpg: 'DBClusterParameterGroupName', sng: 'DBSubnetGroupName', global: 'GlobalClusterIdentifier',
  cluster: 'DBClusterIdentifier', instance: 'DBInstanceIdentifier', es: 'SubscriptionName',
};
const ARN_KIND: Readonly<Record<Kind, string>> = { cpg: 'cluster-pg', sng: 'subgrp', global: 'global-cluster', cluster: 'cluster', instance: 'db', es: 'es' };

/** CloudFormation のレジストリスキーマにある書ける項目（読み取り専用は除く）。これ以外は MapperError。 */
export const CFN_FIELDS: Readonly<Record<Kind, readonly string[]>> = {
  cluster: ['AvailabilityZones', 'BackupRetentionPeriod', 'CopyTagsToSnapshot', 'DBClusterIdentifier', 'DBClusterParameterGroupName', 'DBSubnetGroupName',
    'DeletionProtection', 'EnableCloudwatchLogsExports', 'EngineVersion', 'GlobalClusterIdentifier', 'KmsKeyId', 'ManageMasterUserPassword', 'MasterUserPassword',
    'MasterUserSecretKmsKeyId', 'MasterUsername', 'NetworkType', 'Port', 'PreferredBackupWindow', 'PreferredMaintenanceWindow', 'RestoreToTime', 'RestoreType',
    'RotateMasterUserPassword', 'ServerlessV2ScalingConfiguration', 'SnapshotIdentifier', 'SourceDBClusterIdentifier', 'StorageEncrypted', 'StorageType',
    'Tags', 'UseLatestRestorableTime', 'VpcSecurityGroupIds'],
  instance: ['AutoMinorVersionUpgrade', 'AvailabilityZone', 'CACertificateIdentifier', 'CertificateRotationRestart', 'DBClusterIdentifier', 'DBInstanceClass',
    'DBInstanceIdentifier', 'EnablePerformanceInsights', 'PreferredMaintenanceWindow', 'Tags'],
  cpg: ['Description', 'Family', 'Name', 'Parameters', 'Tags'],
  sng: ['DBSubnetGroupDescription', 'DBSubnetGroupName', 'SubnetIds', 'Tags'],
  es: ['Enabled', 'EventCategories', 'SnsTopicArn', 'SourceIds', 'SourceType', 'SubscriptionName'],
  global: ['DeletionProtection', 'Engine', 'EngineVersion', 'GlobalClusterIdentifier', 'SourceDBClusterIdentifier', 'StorageEncrypted', 'Tags'],
};
/** CloudFormation の名前 -> API の名前。 */
export const RENAMES: Readonly<Partial<Record<Kind, Readonly<Record<string, string>>>>> = {
  cpg: { Name: 'DBClusterParameterGroupName', Family: 'DBParameterGroupFamily' },
};
/** CloudFormation にしか無い、更新のふるまいだけを決める項目（作成の API 入力には無い）。落とす。 */
export const CFN_ONLY: Readonly<Partial<Record<Kind, readonly string[]>>> = {
  cluster: ['RotateMasterUserPassword'],
  instance: ['CertificateRotationRestart'],
};

/** 呼び出しのときに本物の値に替えるトークン。 */
export const refToken = (id: string) => `\${cdkpf:ref:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(ref|arn):([^}]+)\}/g;
/** CloudFormation が生成する名前の代わり（call で乱数に替える）。 */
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

function realRef(type: string, id: string, attr?: string): string | undefined {
  const k = KIND_OF[type];
  if (k !== undefined) {
    if (attr === undefined) return refToken(id);
    if (k === 'global' && attr === 'GlobalClusterArn') return arnToken(id);
    if ((k === 'cluster' || k === 'instance') && attr === 'Port') return '27017';
    if ((k === 'cluster' || k === 'instance') && attr === 'Endpoint') return `cdkpf-${hexOf(id, 8)}.docdb.${REGION}.amazonaws.com`;
    if (k === 'cluster' && attr === 'ReadEndpoint') return `cdkpf-${hexOf(id, 8)}.cluster-ro.docdb.${REGION}.amazonaws.com`;
    return undefined;
  }
  switch (type) {
    case VPC: return attr === undefined || attr === 'VpcId' ? refToken(id) : undefined;
    case SUBNET: return attr === undefined || attr === 'SubnetId' ? refToken(id) : undefined;
    case SG: return attr === undefined || attr === 'GroupId' ? refToken(id) : undefined;
    case TOPIC: return attr === undefined || attr === 'TopicArn' ? refToken(id) : undefined;
    default: return undefined;
  }
}

/** 値の中の組み込み関数を解決する（擬似パラメータ、作るもののトークン）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const ref = (id: string, attr?: string): string | undefined => {
    const t = resources[id]?.Type;
    return typeof t === 'string' ? realRef(t, id, attr) : undefined;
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

/** CloudFormation の値を SDK スキーマの型に写す（名前は写す前にそろえておく）。知らない項目は MapperError。 */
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
      // Timestamp（RestoreToTime）。文字列のまま Date にする
      if (typeof v !== 'string' || Number.isNaN(Date.parse(v))) throw new MapperError(`${where}: not a timestamp: ${JSON.stringify(v)}`);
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

const S = (name: string): any => (docdbSdk as any)[`${name}$`];

// ---------------------------------------------------------------- mapper

/** 呼び出しの種類（cluster は作成か時点復元）。 */
export type Op = 'create' | 'restore';

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly op: Op;
  readonly input: Record<string, unknown>;
  /** 作成のあとの呼び出し（パラメータ）。 */
  readonly after?: Record<string, unknown>[];
}

export interface Prereq { readonly logicalId: string; readonly type: string; readonly input: Record<string, unknown> }

export interface DocdbApiInput {
  /** エミュレータの EC2 / SNS に先に作るもの。 */
  readonly prereqs: Prereq[];
  /** 作る順。 */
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

const MESSAGE: Readonly<Record<Kind, string>> = {
  cpg: 'CreateDBClusterParameterGroupMessage', sng: 'CreateDBSubnetGroupMessage', global: 'CreateGlobalClusterMessage',
  cluster: 'CreateDBClusterMessage', instance: 'CreateDBInstanceMessage', es: 'CreateEventSubscriptionMessage',
};

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const raw = props === undefined ? {} : props;
  if (!isObj(raw)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const unknown = Object.keys(raw).filter((k) => !CFN_FIELDS[kind].includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  const p = resolveValue(raw, resources, where) as Record<string, any>;
  const renamed: Record<string, any> = {};
  for (const [k, v] of Object.entries(p)) {
    if (CFN_ONLY[kind]?.includes(k)) continue;
    renamed[RENAMES[kind]?.[k] ?? k] = v;
  }
  let op: Op = 'create';
  let message = MESSAGE[kind];
  const after: Record<string, unknown>[] = [];
  if (kind === 'cpg') {
    const { Parameters } = renamed;
    delete renamed.Parameters;
    if (Parameters !== undefined) after.push(...mapParameters(Parameters, `${where}.Parameters`));
  }
  if (kind === 'global' && renamed.Tags !== undefined) throw new MapperError(`${where}.Tags: CreateGlobalCluster takes no tags`);
  if (kind === 'cluster') {
    if (renamed.SnapshotIdentifier !== undefined) throw new MapperError(`${where}.SnapshotIdentifier: needs another API than CreateDBCluster (RestoreDBClusterFromSnapshot)`);
    if (renamed.SourceDBClusterIdentifier !== undefined) {
      op = 'restore';
      message = 'RestoreDBClusterToPointInTimeMessage';
    } else {
      for (const k of ['RestoreToTime', 'RestoreType', 'UseLatestRestorableTime']) {
        if (renamed[k] !== undefined) throw new MapperError(`${where}.${k}: only for a restore (SourceDBClusterIdentifier), not CreateDBCluster`);
      }
      renamed.Engine = 'docdb';
    }
  }
  if (kind === 'instance') renamed.Engine = 'docdb';
  const input = toShape(renamed, S(message), where) as Record<string, unknown>;
  const nf = NAME_FIELD[kind];
  if (input[nf] === undefined) input[nf] = nameToken(logicalId);
  return { logicalId, kind, op, input, ...(after.length ? { after } : {}) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];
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

/**
 * 作る順の重み。グローバルクラスターはメンバーより先、ただし SourceDBClusterIdentifier でクラスターから作るものは
 * インスタンスのあと。時点復元のクラスターはソースのクラスターのあと（ソースは available になっている）。
 */
function orderOf(c: ResourceCall): number {
  switch (c.kind) {
    case 'cpg': return 0;
    case 'sng': return 1;
    case 'global': return c.input.SourceDBClusterIdentifier === undefined ? 2 : 6;
    case 'cluster': return c.op === 'restore' ? 4 : 3;
    case 'instance': return 5;
    default: return 7;
  }
}

export function toApiInput(template: any): DocdbApiInput {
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
    if (PREREQ_FIELDS[type]) { prereqs.push(mapPrereq(type, r.Properties, id, resources)); continue; }
    calls.push(mapResource(type, r.Properties, id, resources));
  }
  if (!calls.length) throw new MapperError('no AWS::DocDB resource');
  calls.sort((a, b) => orderOf(a) - orderOf(b) || a.logicalId.localeCompare(b.logicalId));
  prereqs.sort((a, b) => PREREQ_ORDER.indexOf(a.type) - PREREQ_ORDER.indexOf(b.type) || a.logicalId.localeCompare(b.logicalId));
  return { prereqs, calls };
}

// ---------------------------------------------------------------- names

/** 名前の置き換え表（書かれた名前と生成の名前 -> 送る名前）。小文字で引く（識別子は大文字小文字を区別しない）。 */
export function nameMap(input: DocdbApiInput): Map<string, string> {
  const m = new Map<string, string>();
  const hex = randomBytes(4).toString('hex');
  for (const c of input.calls) {
    const n = c.input[NAME_FIELD[c.kind]];
    if (typeof n !== 'string' || n.includes('${cdkpf:') || m.has(n.toLowerCase())) continue;
    m.set(n.toLowerCase(), n === nameToken(c.logicalId) ? `cdkpf-${c.logicalId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 20)}-${hex}` : rerandomize(n));
  }
  return m;
}

/** トークンと名前を実際の値に置き換える。名前は文字列の値がまるごと一致したときだけ替える。Date はそのまま。 */
export function replaceTokens<T>(v: T, refs: Record<string, string>, arns: Record<string, string>, names: Map<string, string>): T {
  const walk = (x: unknown): unknown => {
    if (x instanceof Date) return x;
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
const same = (k: string): Getter => (g) => g?.[k];
const ECHO: Readonly<Record<Kind, Readonly<Record<string, Getter>>>> = {
  cluster: {
    ...Object.fromEntries(['DBClusterIdentifier', 'AvailabilityZones', 'BackupRetentionPeriod', 'EngineVersion', 'MasterUsername', 'PreferredBackupWindow',
      'PreferredMaintenanceWindow', 'StorageEncrypted', 'DeletionProtection', 'StorageType', 'ServerlessV2ScalingConfiguration', 'NetworkType',
      'CopyTagsToSnapshot', 'Engine'].map((k) => [k, same(k)])),
    EnableCloudwatchLogsExports: same('EnabledCloudwatchLogsExports'),
    DBClusterParameterGroupName: same('DBClusterParameterGroup'),
    DBSubnetGroupName: same('DBSubnetGroup'),
    VpcSecurityGroupIds: (g) => g?.VpcSecurityGroups?.map((x: any) => x.VpcSecurityGroupId),
  },
  instance: {
    ...Object.fromEntries(['DBInstanceIdentifier', 'DBInstanceClass', 'Engine', 'AvailabilityZone', 'PreferredMaintenanceWindow', 'AutoMinorVersionUpgrade',
      'DBClusterIdentifier', 'CACertificateIdentifier', 'PromotionTier'].map((k) => [k, same(k)])),
    EnablePerformanceInsights: same('PerformanceInsightsEnabled'),
  },
  cpg: { DBClusterParameterGroupName: same('DBClusterParameterGroupName'), DBParameterGroupFamily: same('DBParameterGroupFamily'), Description: same('Description') },
  sng: { DBSubnetGroupName: same('DBSubnetGroupName'), DBSubnetGroupDescription: same('DBSubnetGroupDescription'), SubnetIds: (g) => g?.Subnets?.map((s: any) => s.SubnetIdentifier) },
  es: { SnsTopicArn: same('SnsTopicArn'), SourceType: same('SourceType'), EventCategories: (g) => g?.EventCategoriesList, SourceIds: (g) => g?.SourceIdsList, Enabled: same('Enabled') },
  global: Object.fromEntries(['GlobalClusterIdentifier', 'Engine', 'EngineVersion', 'DeletionProtection', 'StorageEncrypted'].map((k) => [k, same(k)])),
};
const CASELESS = new Set(['DBInstanceIdentifier', 'DBClusterIdentifier', 'DBClusterParameterGroupName', 'DBSubnetGroupName', 'GlobalClusterIdentifier',
  'PreferredMaintenanceWindow', 'PreferredBackupWindow', 'DBParameterGroupFamily']);
const UNORDERED = new Set(['AvailabilityZones', 'EnableCloudwatchLogsExports', 'SubnetIds', 'EventCategories', 'SourceIds', 'VpcSecurityGroupIds']);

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

interface Clients { readonly docdb: DocDBClient; readonly ec2: EC2Client; readonly sns: SNSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { docdb: new DocDBClient(clientConfig(conn)), ec2: new EC2Client(clientConfig(conn)), sns: new SNSClient(clientConfig(conn)) };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const arnOf = (kind: Kind, name: string) => (kind === 'global'
  ? `arn:aws:rds::${EMULATOR_ACCOUNT}:global-cluster:${name}`
  : `arn:aws:rds:${REGION}:${EMULATOR_ACCOUNT}:${ARN_KIND[kind]}:${name}`);
const notFound = (e: any) => /NotFound/.test(String(e?.name ?? e?.Code ?? ''));

async function describe(c: DocDBClient, kind: Kind, name: string): Promise<any> {
  switch (kind) {
    case 'instance': return (await c.send(new DescribeDBInstancesCommand({ DBInstanceIdentifier: name }))).DBInstances?.[0];
    case 'cluster': return (await c.send(new DescribeDBClustersCommand({ DBClusterIdentifier: name }))).DBClusters?.[0];
    case 'cpg': return (await c.send(new DescribeDBClusterParameterGroupsCommand({ DBClusterParameterGroupName: name }))).DBClusterParameterGroups?.[0];
    case 'sng': return (await c.send(new DescribeDBSubnetGroupsCommand({ DBSubnetGroupName: name }))).DBSubnetGroups?.[0];
    case 'global': return (await c.send(new DescribeGlobalClustersCommand({ GlobalClusterIdentifier: name }))).GlobalClusters?.[0];
    default: return (await c.send(new DescribeEventSubscriptionsCommand({ SubscriptionName: name }))).EventSubscriptionsList?.[0];
  }
}

const statusOf = (kind: Kind, got: any): string | undefined => (kind === 'instance' ? got?.DBInstanceStatus : got?.Status);
const SETTLES = new Set<Kind>(['instance', 'cluster', 'global']);
const TRANSITIONAL = new Set(['creating', 'backing-up', 'modifying', 'rebooting', 'resetting-master-credentials', 'renaming', 'upgrading', 'starting',
  'configuring-log-exports', 'migrating']);

async function settle(c: DocDBClient, kind: Kind, name: string): Promise<{ status?: string; got?: any }> {
  for (let i = 0; i < 300; i++) {
    const got = await describe(c, kind, name);
    const status = statusOf(kind, got);
    if (status === undefined || !TRANSITIONAL.has(status)) return { status, got };
    await sleep(200);
  }
  return { status: 'creating' };
}

/** 消して、消えるまで待つ（残すとエミュレータの上限と名前の衝突で後の変異体が偽の疑いになる）。 */
async function remove(c: DocDBClient, kind: Kind, name: string, input: Record<string, unknown>): Promise<void> {
  if (SETTLES.has(kind)) await settle(c, kind, name).catch(() => undefined);
  if (kind === 'cluster') {
    if (input.GlobalClusterIdentifier !== undefined) {
      await c.send(new RemoveFromGlobalClusterCommand({ GlobalClusterIdentifier: String(input.GlobalClusterIdentifier), DbClusterIdentifier: arnOf('cluster', name) })).catch(() => undefined);
      await settle(c, kind, name).catch(() => undefined);
    }
    if (input.DeletionProtection === true) {
      await c.send(new ModifyDBClusterCommand({ DBClusterIdentifier: name, DeletionProtection: false, ApplyImmediately: true })).catch(() => undefined);
      await settle(c, kind, name).catch(() => undefined);
    }
  }
  if (kind === 'global') {
    const got = await describe(c, kind, name).catch(() => undefined);
    for (const m of got?.GlobalClusterMembers ?? []) {
      await c.send(new RemoveFromGlobalClusterCommand({ GlobalClusterIdentifier: name, DbClusterIdentifier: m.DBClusterArn })).catch(() => undefined);
    }
  }
  const del = async () => {
    switch (kind) {
      case 'instance': return c.send(new DeleteDBInstanceCommand({ DBInstanceIdentifier: name }));
      case 'cluster': return c.send(new DeleteDBClusterCommand({ DBClusterIdentifier: name, SkipFinalSnapshot: true }));
      case 'cpg': return c.send(new DeleteDBClusterParameterGroupCommand({ DBClusterParameterGroupName: name }));
      case 'sng': return c.send(new DeleteDBSubnetGroupCommand({ DBSubnetGroupName: name }));
      case 'global': return c.send(new DeleteGlobalClusterCommand({ GlobalClusterIdentifier: name }));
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

async function create(c: DocDBClient, call: ResourceCall, input: Record<string, unknown>): Promise<void> {
  switch (call.kind) {
    case 'cpg': await c.send(new CreateDBClusterParameterGroupCommand(input as any)); return;
    case 'sng': await c.send(new CreateDBSubnetGroupCommand(input as any)); return;
    case 'global': await c.send(new CreateGlobalClusterCommand(input as any)); return;
    case 'cluster':
      if (call.op === 'restore') await c.send(new RestoreDBClusterToPointInTimeCommand(input as any));
      else await c.send(new CreateDBClusterCommand(input as any));
      return;
    case 'instance': await c.send(new CreateDBInstanceCommand(input as any)); return;
    default: await c.send(new CreateEventSubscriptionCommand(input as any));
  }
}

async function parameterRoundTrip(c: DocDBClient, name: string, after: Record<string, unknown>[], at: string): Promise<string[]> {
  const sent = after.flatMap((x) => x.Parameters as { ParameterName: string; ParameterValue: string }[]);
  if (!sent.length) return [];
  const got = (await c.send(new DescribeDBClusterParametersCommand({ DBClusterParameterGroupName: name, Source: 'user' }))).Parameters ?? [];
  const byName = new Map(got.map((p) => [p.ParameterName, p.ParameterValue]));
  return sent.filter((p) => byName.get(p.ParameterName) !== p.ParameterValue)
    .map((p) => `${at}Parameters.${p.ParameterName}: submitted ${JSON.stringify(p.ParameterValue)} != returned ${JSON.stringify(byName.get(p.ParameterName))}`);
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: DocdbApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { docdb, ec2, sns } = clients(conn);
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
        await create(docdb, r, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      cleanup.push(() => remove(docdb, r.kind, name, send));
      refs[r.logicalId] = name;
      arns[r.logicalId] = arnOf(r.kind, name);
      if (SETTLES.has(r.kind)) {
        let s: { status?: string; got?: any };
        try {
          s = await settle(docdb, r.kind, name);
        } catch (e) {
          return fail('describe', e);
        }
        if (s.status !== 'available') {
          if (s.status === 'creating') return { outcome: 'inconclusive', stage: 'settle', errorCode: 'creating', errorMessage: 'still creating after 60 s' };
          return { outcome: 'rejected', errorCode: `status:${s.status}`, errorMessage: String(s.status) };
        }
      }
      for (const x of after) {
        try {
          await docdb.send(new ModifyDBClusterParameterGroupCommand({ DBClusterParameterGroupName: name, ...x } as any));
        } catch (e) {
          return reject(e, `follow-up ${r.kind} ${r.logicalId}`);
        }
      }
      created.push({ call: r, name, send, after });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        const got = await describe(docdb, x.call.kind, x.name);
        const echoed = x.call.op === 'restore' ? { DBClusterIdentifier: x.send.DBClusterIdentifier } : x.send;
        mismatches.push(...roundTrip(x.call.kind, echoed, got, `${x.call.logicalId}.`));
        if (x.call.kind === 'cpg') mismatches.push(...await parameterRoundTrip(docdb, x.name, x.after, `${x.call.logicalId}.`));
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

const docdbIds = (template: any): string[] => Object.keys(template?.Resources ?? {}).sort().filter((id) => KIND_OF[template.Resources[id]?.Type] !== undefined);

/**
 * 変異の対象にするリソース: pass と fail で同じ論理 ID・同じタイプなのにプロパティが違う最初の DocumentDB リソース、
 * 無ければ論理 ID 順で最初の DocumentDB リソース。
 */
export function targetOf(pass: any, fail?: any): string {
  const ids = docdbIds(pass);
  if (!ids.length) throw new MapperError('no AWS::DocDB resource');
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
  DBInstanceClass: ['db.t3.medium', 'db.t4g.medium', 'db.r5.large', 'db.r6g.large', 'db.r6gd.xlarge', 'db.r8g.large', 'db.serverless', 'db.m5.large', 'db.t3.micro', 'db.t2.medium', 'r6g.large'],
  StorageType: ['standard', 'iopt1', 'gp3', 'IOPT1'],
  NetworkType: ['IPV4', 'DUAL', 'ipv4'],
  EngineVersion: ['3.6.0', '4.0.0', '5.0.0', '8.0.0', '5.0', '6.0.0'],
  Family: ['docdb3.6', 'docdb4.0', 'docdb5.0', 'docdb8.0', 'docdb6.0', 'DocDB5.0'],
  EnableCloudwatchLogsExports: ['audit', 'profiler', 'error', 'postgresql'],
  SourceType: ['db-instance', 'db-cluster', 'db-parameter-group', 'db-security-group', 'db-snapshot', 'db-cluster-snapshot', 'DB-INSTANCE'],
  EventCategories: ['availability', 'backup', 'configuration change', 'creation', 'deletion', 'failover', 'failure', 'maintenance', 'notification', 'recovery', 'low storage'],
  CACertificateIdentifier: ['rds-ca-2019', 'rds-ca-rsa2048-g1', 'rds-ca-rsa4096-g1', 'rds-ca-ecc384-g1', 'rds-ca-bogus'],
  RestoreType: ['full-copy', 'copy-on-write', 'Full-Copy'],
  Engine: ['docdb', 'DocDB', 'aurora-postgresql'],
  AvailabilityZone: ['us-east-1a', 'us-east-1f', 'us-west-2a', 'use1-az1'],
};

const WINDOWS: Record<string, string[]> = {
  PreferredBackupWindow: ['03:00-03:30', '03:00-03:29', '23:45-00:15', '03:00-04:00', '3:00-4:00', '03:00-03:00', '25:00-26:00', '03:00', 'sun:03:00-sun:04:00', ''],
  PreferredMaintenanceWindow: ['sun:05:00-sun:05:30', 'sun:05:00-sun:05:29', 'sat:23:45-sun:00:15', 'sun:03:00-sun:04:00', 'Sun:05:00-Sun:06:00', 'xyz:05:00-sun:06:00', '05:00-06:00', ''],
};

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, v + 0.5, v - 0.5])].filter((x) => x !== v);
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
const NAME_KEYS = ['DBInstanceIdentifier', 'DBClusterIdentifier', 'Name', 'DBSubnetGroupName', 'SubscriptionName', 'GlobalClusterIdentifier'];
const MASTER_USERNAMES = ['a', 'a'.repeat(63), 'a'.repeat(64), 'admin', 'serviceadmin', 'root', '1abc', 'a_b', 'a-b', 'A1', ''];
const PASSWORDS = ['a'.repeat(7), 'a'.repeat(8), 'a'.repeat(100), 'a'.repeat(101), 'bench@pass1', 'bench/pass1', 'bench"pass1', 'bench pass1', 'bench\'pass1'];

function* gNames(base: P): Gen {
  for (const k of NAME_KEYS) if (k in base && !intrinsic(base[k])) for (const n of NAMES) yield ['name', { ...clone(base), [k]: n }];
  if ('MasterUsername' in base) for (const n of MASTER_USERNAMES) yield ['master-username', { ...clone(base), MasterUsername: n }];
  if ('MasterUserPassword' in base) for (const n of PASSWORDS) yield ['password', { ...clone(base), MasterUserPassword: n }];
}

/** 項目を足す（pass に無いものを、よくある値で）。復元のクラスターには足さない（復元の API に無い項目は写像の誤り）。 */
const ADDITIONS: Readonly<Record<Kind, Readonly<Record<string, unknown>>>> = {
  cluster: {
    Port: 27018, BackupRetentionPeriod: 36, StorageType: 'iopt1', EngineVersion: '5.0.0', ServerlessV2ScalingConfiguration: { MinCapacity: 0.5, MaxCapacity: 1 },
    EnableCloudwatchLogsExports: ['audit', 'profiler'], ManageMasterUserPassword: true, DeletionProtection: true, StorageEncrypted: true, NetworkType: 'DUAL',
    AvailabilityZones: ['us-east-1a', 'us-east-1b'], PreferredBackupWindow: '03:00-03:30', PreferredMaintenanceWindow: 'sun:05:00-sun:05:30',
    CopyTagsToSnapshot: true, MasterUserSecretKmsKeyId: 'alias/aws/secretsmanager', KmsKeyId: 'alias/aws/rds',
  },
  instance: {
    AutoMinorVersionUpgrade: false, AvailabilityZone: 'us-east-1a', CACertificateIdentifier: 'rds-ca-rsa2048-g1', EnablePerformanceInsights: true,
    PreferredMaintenanceWindow: 'sun:05:00-sun:05:30',
  },
  cpg: {}, sng: {}, global: { DeletionProtection: true, StorageEncrypted: true, EngineVersion: '5.0.0' },
  es: { Enabled: false, SourceType: 'db-cluster', EventCategories: ['failover'], SourceIds: ['cdkpf-x'] },
};

function* gAdditions(kind: Kind, base: P): Gen {
  if (kind === 'cluster' && base.SourceDBClusterIdentifier !== undefined) return;
  for (const [k, v] of Object.entries(ADDITIONS[kind])) if (!(k in base)) yield ['added', { ...clone(base), [k]: clone(v) }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames];

// ---------------------------------------------------------------- known gaps

export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const docdb: ApiFamily = {
  name: 'docdb',
  resourceTypes: [CPG, SNG, GLOBAL, CLUSTER, INSTANCE, ES],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-docdb-')).sort(),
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
    for (const id of docdbIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(docdbIds(template).map((id) => [id, propsOf(template, id)])),
};
