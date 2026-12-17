/**
 * emulator-sweep の Amazon Keyspaces（Cassandra）ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Keyspaces リソースを API で作る:
 *   AWS::Cassandra::Keyspace -> CreateKeyspace、GetKeyspace / ListTagsForResource で往復
 *   AWS::Cassandra::Type     -> CreateType、GetType で往復
 *   AWS::Cassandra::Table    -> CreateTable（GetTable で CREATING が終わるまで待つ）、GetTable / ListTagsForResource で往復
 * 参照の順（Ref / DependsOn）に作る。キースペースの削除は表と型ごと消える（エミュレータは同期、1.0.1111 で実測）。
 *
 * 写し方（CloudFormation -> API）:
 *   Keyspace: KeyspaceName -> keyspaceName、ReplicationSpecification.{ReplicationStrategy, RegionList} ->
 *     replicationSpecification.{replicationStrategy, regionList}、ClientSideTimestampsEnabled true ->
 *     clientSideTimestamps {status: ENABLED}（API の値は ENABLED だけなので false は送らない）、Tags [{Key, Value}] -> tags [{key, value}]
 *   Type: Fields [{FieldName, FieldType}] -> fieldDefinitions [{name, type}]
 *   Table: PartitionKeyColumns / ClusteringKeyColumns[].Column / RegularColumns -> schemaDefinition.allColumns（この順）と
 *     partitionKeys / clusteringKeys（OrderBy -> orderBy、省略は CloudFormation の既定 ASC）、
 *     BillingMode.Mode ON_DEMAND -> capacitySpecification.throughputMode PAY_PER_REQUEST（PROVISIONED はそのまま、
 *     それ以外の文字列もそのまま送ってサービスに判定させる）、ProvisionedThroughput -> read/writeCapacityUnits、
 *     PointInTimeRecoveryEnabled -> pointInTimeRecovery.status ENABLED / DISABLED、DefaultTimeToLive -> defaultTimeToLive、
 *     EncryptionSpecification -> encryptionSpecification.{type, kmsKeyIdentifier}、AutoScalingSpecifications ->
 *     autoScalingSpecification（項目名は先頭小文字）、ReplicaSpecifications -> replicaSpecifications、CdcSpecification ->
 *     cdcSpecification、WarmThroughput -> warmThroughputSpecification、ClientSideTimestampsEnabled / Tags は Keyspace と同じ。
 * 名前: 書かれたとおりに送る（名前の書式は変異で測る）。省略されたら CloudFormation と同じく生成する（論理 ID から決まる
 * 有効な名前）。名前がぶつからないよう、呼び出しの前にエミュレータの system 以外のキースペースを全部消す。
 * このファミリーはエミュレータを専有する前提（並べて sweep しない）。
 *
 * 参照: Keyspace の Ref はキースペース名、Type / Table の Ref は `<keyspace>|<name>`（CloudFormation の戻り値）。
 * AWS::KMS::Key は前提リソースとしてエミュレータの KMS に作り（KeySpec / KeyUsage / Description / KeyPolicy を写す）、
 * Ref はキー ID、GetAtt Arn は ARN。呼び出しの最後に削除を予約する。Fn::Sub / Fn::Join は擬似パラメータと上の参照だけ解く。
 * 未知のプロパティ・ほかのリソースタイプ・ほかの組み込み関数は MapperError（黙って捨てない）。
 */
import { createHash } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateKeyspaceCommand, CreateTableCommand, CreateTypeCommand, DeleteKeyspaceCommand, GetKeyspaceCommand, GetTableCommand,
  GetTypeCommand, KeyspacesClient, ListKeyspacesCommand, ListTagsForResourceCommand,
} from '@aws-sdk/client-keyspaces';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateKeyCommand, KMSClient, ScheduleKeyDeletionCommand } from '@aws-sdk/client-kms';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::Cassandra::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

export type Kind = 'keyspace' | 'type' | 'table';
const KINDS: readonly Kind[] = ['keyspace', 'type', 'table'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Keyspace`]: 'keyspace',
  [`${NS}Type`]: 'type',
  [`${NS}Table`]: 'table',
};
const KMS_KEY = 'AWS::KMS::Key';

/** エミュレータの KMS に作るキーの ID / ARN（call が置き換える）。 */
export const kmsIdToken = (id: string) => `\${cdkpf:kmsid:${id}}`;
export const kmsArnToken = (id: string) => `\${cdkpf:kmsarn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(kmsid|kmsarn):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const lc = (id: string) => id.toLowerCase().replace(/[^a-z0-9]/g, '');
const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);

/** CloudFormation が名前を生成するときの代わり（キースペース・表とも [a-zA-Z0-9][a-zA-Z0-9_]{0,47}）。 */
export const generatedName = (id: string) => `cdkpf_${lc(id).slice(0, 20)}_${hexOf(id, 8)}`;

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function list(v: unknown, where: string): any[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v;
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

function num(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** Keyspaces リソースの名前（書かれていなければ生成）。参照で解けなければ MapperError。 */
function nameOf(resources: Record<string, any>, id: string, seen: Set<string>): string {
  const r = resources[id];
  const kind = KIND_OF[r?.Type];
  const p = isObj(r?.Properties) ? r.Properties : {};
  const key = kind === 'keyspace' ? 'KeyspaceName' : kind === 'type' ? 'TypeName' : 'TableName';
  const own = p[key] === undefined ? generatedName(id) : str(resolveValue(p[key], resources, `${id}.Properties.${key}`, seen), `${id}.Properties.${key}`);
  if (kind === 'keyspace') return own;
  const ks = p.KeyspaceName === undefined ? '' : str(resolveValue(p.KeyspaceName, resources, `${id}.Properties.KeyspaceName`, seen), `${id}.Properties.KeyspaceName`);
  return `${ks}|${own}`;
}

function refValue(resources: Record<string, any>, id: string, attr: string | undefined, seen: Set<string>): string | undefined {
  const t = typeof id === 'string' ? resources[id]?.Type : undefined;
  if (t === undefined) return undefined;
  if (t === KMS_KEY) return attr === undefined || attr === 'KeyId' ? kmsIdToken(id) : attr === 'Arn' ? kmsArnToken(id) : undefined;
  const kind = KIND_OF[t];
  if (kind === undefined) return undefined;
  if (seen.has(id)) throw new MapperError(`circular reference through ${id}`);
  const s2 = new Set(seen).add(id);
  if (attr === undefined) return nameOf(resources, id, s2);
  if (attr === 'Arn' && kind !== 'type') {
    const n = nameOf(resources, id, s2);
    return kind === 'keyspace' ? `arn:aws:cassandra:${REGION}:${EMULATOR_ACCOUNT}:/keyspace/${n}/`
      : `arn:aws:cassandra:${REGION}:${EMULATOR_ACCOUNT}:/keyspace/${n.split('|')[0]}/table/${n.split('|')[1]}`;
  }
  return undefined;
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string, seen: Set<string> = new Set()): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`, seen));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? refValue(resources, v.Ref, undefined, seen) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? [ga.split('.')[0], ga.split('.').slice(1).join('.')] : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? refValue(resources, id, attr, seen) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const i = name.indexOf('.');
      const r = i < 0 ? refValue(resources, name, undefined, seen) : refValue(resources, name.slice(0, i), name.slice(i + 1), seen);
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], resources, `${where}.Fn::Join`, seen);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`, seen);
  return out;
}

// ---------------------------------------------------------------- mapper

const tags = (v: unknown, where: string) => list(v, where).map((t, i) => {
  const o = obj(t, `${where}[${i}]`);
  only(o, ['Key', 'Value'], `${where}[${i}]`);
  return { key: str(o.Key, `${where}[${i}].Key`), value: str(o.Value, `${where}[${i}].Value`) };
});

function mapKeyspace(p: Record<string, any>, where: string, logicalId: string): Record<string, unknown> {
  only(p, ['KeyspaceName', 'ReplicationSpecification', 'ClientSideTimestampsEnabled', 'Tags'], where);
  const out: Record<string, unknown> = { keyspaceName: p.KeyspaceName === undefined ? generatedName(logicalId) : str(p.KeyspaceName, `${where}.KeyspaceName`) };
  if (p.ReplicationSpecification !== undefined) {
    const r = obj(p.ReplicationSpecification, `${where}.ReplicationSpecification`);
    only(r, ['ReplicationStrategy', 'RegionList'], `${where}.ReplicationSpecification`);
    const spec: Record<string, unknown> = {};
    if (r.ReplicationStrategy !== undefined) spec.replicationStrategy = str(r.ReplicationStrategy, `${where}.ReplicationSpecification.ReplicationStrategy`);
    if (r.RegionList !== undefined) spec.regionList = list(r.RegionList, `${where}.ReplicationSpecification.RegionList`).map((x, i) => str(x, `${where}.ReplicationSpecification.RegionList[${i}]`));
    out.replicationSpecification = spec;
  }
  if (p.ClientSideTimestampsEnabled !== undefined && bool(p.ClientSideTimestampsEnabled, `${where}.ClientSideTimestampsEnabled`)) out.clientSideTimestamps = { status: 'ENABLED' };
  if (p.Tags !== undefined) out.tags = tags(p.Tags, `${where}.Tags`);
  return out;
}

function mapType(p: Record<string, any>, where: string): Record<string, unknown> {
  only(p, ['KeyspaceName', 'TypeName', 'Fields'], where);
  const out: Record<string, unknown> = {
    keyspaceName: str(p.KeyspaceName, `${where}.KeyspaceName`),
    typeName: str(p.TypeName, `${where}.TypeName`),
  };
  if (p.Fields !== undefined) {
    out.fieldDefinitions = list(p.Fields, `${where}.Fields`).map((f, i) => {
      const o = obj(f, `${where}.Fields[${i}]`);
      only(o, ['FieldName', 'FieldType'], `${where}.Fields[${i}]`);
      return { name: str(o.FieldName, `${where}.Fields[${i}].FieldName`), type: str(o.FieldType, `${where}.Fields[${i}].FieldType`) };
    });
  }
  return out;
}

function column(v: unknown, where: string): { name: string; type: string } {
  const o = obj(v, where);
  only(o, ['ColumnName', 'ColumnType'], where);
  return { name: str(o.ColumnName, `${where}.ColumnName`), type: str(o.ColumnType, `${where}.ColumnType`) };
}

function mapAutoScalingSetting(v: unknown, where: string): Record<string, unknown> {
  const o = obj(v, where);
  only(o, ['AutoScalingDisabled', 'MinimumUnits', 'MaximumUnits', 'ScalingPolicy'], where);
  const out: Record<string, unknown> = {};
  if (o.AutoScalingDisabled !== undefined) out.autoScalingDisabled = bool(o.AutoScalingDisabled, `${where}.AutoScalingDisabled`);
  if (o.MinimumUnits !== undefined) out.minimumUnits = num(o.MinimumUnits, `${where}.MinimumUnits`);
  if (o.MaximumUnits !== undefined) out.maximumUnits = num(o.MaximumUnits, `${where}.MaximumUnits`);
  if (o.ScalingPolicy !== undefined) {
    const sp = obj(o.ScalingPolicy, `${where}.ScalingPolicy`);
    only(sp, ['TargetTrackingScalingPolicyConfiguration'], `${where}.ScalingPolicy`);
    const policy: Record<string, unknown> = {};
    if (sp.TargetTrackingScalingPolicyConfiguration !== undefined) {
      const w = `${where}.ScalingPolicy.TargetTrackingScalingPolicyConfiguration`;
      const t = obj(sp.TargetTrackingScalingPolicyConfiguration, w);
      only(t, ['DisableScaleIn', 'ScaleInCooldown', 'ScaleOutCooldown', 'TargetValue'], w);
      const c: Record<string, unknown> = {};
      if (t.DisableScaleIn !== undefined) c.disableScaleIn = bool(t.DisableScaleIn, `${w}.DisableScaleIn`);
      if (t.ScaleInCooldown !== undefined) c.scaleInCooldown = num(t.ScaleInCooldown, `${w}.ScaleInCooldown`);
      if (t.ScaleOutCooldown !== undefined) c.scaleOutCooldown = num(t.ScaleOutCooldown, `${w}.ScaleOutCooldown`);
      if (t.TargetValue !== undefined) c.targetValue = num(t.TargetValue, `${w}.TargetValue`);
      policy.targetTrackingScalingPolicyConfiguration = c;
    }
    out.scalingPolicy = policy;
  }
  return out;
}

const TABLE_PROPS = [
  'KeyspaceName', 'TableName', 'RegularColumns', 'PartitionKeyColumns', 'ClusteringKeyColumns', 'BillingMode',
  'PointInTimeRecoveryEnabled', 'ClientSideTimestampsEnabled', 'Tags', 'DefaultTimeToLive', 'EncryptionSpecification',
  'AutoScalingSpecifications', 'CdcSpecification', 'ReplicaSpecifications', 'WarmThroughput',
];

function mapTable(p: Record<string, any>, where: string, logicalId: string): Record<string, unknown> {
  only(p, TABLE_PROPS, where);
  const out: Record<string, unknown> = {
    keyspaceName: str(p.KeyspaceName, `${where}.KeyspaceName`),
    tableName: p.TableName === undefined ? generatedName(logicalId) : str(p.TableName, `${where}.TableName`),
  };
  const pk = p.PartitionKeyColumns === undefined ? [] : list(p.PartitionKeyColumns, `${where}.PartitionKeyColumns`).map((c, i) => column(c, `${where}.PartitionKeyColumns[${i}]`));
  const ck = p.ClusteringKeyColumns === undefined ? [] : list(p.ClusteringKeyColumns, `${where}.ClusteringKeyColumns`).map((c, i) => {
    const w = `${where}.ClusteringKeyColumns[${i}]`;
    const o = obj(c, w);
    only(o, ['Column', 'OrderBy'], w);
    return { col: column(o.Column, `${w}.Column`), orderBy: o.OrderBy === undefined ? 'ASC' : str(o.OrderBy, `${w}.OrderBy`) };
  });
  const rc = p.RegularColumns === undefined ? [] : list(p.RegularColumns, `${where}.RegularColumns`).map((c, i) => column(c, `${where}.RegularColumns[${i}]`));
  const schema: Record<string, unknown> = {
    allColumns: [...pk, ...ck.map((c) => c.col), ...rc],
    partitionKeys: pk.map((c) => ({ name: c.name })),
  };
  if (ck.length) schema.clusteringKeys = ck.map((c) => ({ name: c.col.name, orderBy: c.orderBy }));
  out.schemaDefinition = schema;
  if (p.BillingMode !== undefined) {
    const w = `${where}.BillingMode`;
    const b = obj(p.BillingMode, w);
    only(b, ['Mode', 'ProvisionedThroughput'], w);
    const cap: Record<string, unknown> = {};
    if (b.Mode !== undefined) {
      const m = str(b.Mode, `${w}.Mode`);
      cap.throughputMode = m === 'ON_DEMAND' ? 'PAY_PER_REQUEST' : m;
    }
    if (b.ProvisionedThroughput !== undefined) {
      const pt = obj(b.ProvisionedThroughput, `${w}.ProvisionedThroughput`);
      only(pt, ['ReadCapacityUnits', 'WriteCapacityUnits'], `${w}.ProvisionedThroughput`);
      if (pt.ReadCapacityUnits !== undefined) cap.readCapacityUnits = num(pt.ReadCapacityUnits, `${w}.ProvisionedThroughput.ReadCapacityUnits`);
      if (pt.WriteCapacityUnits !== undefined) cap.writeCapacityUnits = num(pt.WriteCapacityUnits, `${w}.ProvisionedThroughput.WriteCapacityUnits`);
    }
    out.capacitySpecification = cap;
  }
  if (p.PointInTimeRecoveryEnabled !== undefined) {
    out.pointInTimeRecovery = { status: bool(p.PointInTimeRecoveryEnabled, `${where}.PointInTimeRecoveryEnabled`) ? 'ENABLED' : 'DISABLED' };
  }
  if (p.ClientSideTimestampsEnabled !== undefined && bool(p.ClientSideTimestampsEnabled, `${where}.ClientSideTimestampsEnabled`)) out.clientSideTimestamps = { status: 'ENABLED' };
  if (p.Tags !== undefined) out.tags = tags(p.Tags, `${where}.Tags`);
  if (p.DefaultTimeToLive !== undefined) out.defaultTimeToLive = num(p.DefaultTimeToLive, `${where}.DefaultTimeToLive`);
  if (p.EncryptionSpecification !== undefined) {
    const w = `${where}.EncryptionSpecification`;
    const e = obj(p.EncryptionSpecification, w);
    only(e, ['EncryptionType', 'KmsKeyIdentifier'], w);
    const enc: Record<string, unknown> = {};
    if (e.EncryptionType !== undefined) enc.type = str(e.EncryptionType, `${w}.EncryptionType`);
    if (e.KmsKeyIdentifier !== undefined) enc.kmsKeyIdentifier = str(e.KmsKeyIdentifier, `${w}.KmsKeyIdentifier`);
    out.encryptionSpecification = enc;
  }
  if (p.AutoScalingSpecifications !== undefined) {
    const w = `${where}.AutoScalingSpecifications`;
    const a = obj(p.AutoScalingSpecifications, w);
    only(a, ['WriteCapacityAutoScaling', 'ReadCapacityAutoScaling'], w);
    const spec: Record<string, unknown> = {};
    if (a.WriteCapacityAutoScaling !== undefined) spec.writeCapacityAutoScaling = mapAutoScalingSetting(a.WriteCapacityAutoScaling, `${w}.WriteCapacityAutoScaling`);
    if (a.ReadCapacityAutoScaling !== undefined) spec.readCapacityAutoScaling = mapAutoScalingSetting(a.ReadCapacityAutoScaling, `${w}.ReadCapacityAutoScaling`);
    out.autoScalingSpecification = spec;
  }
  if (p.ReplicaSpecifications !== undefined) {
    out.replicaSpecifications = list(p.ReplicaSpecifications, `${where}.ReplicaSpecifications`).map((r, i) => {
      const w = `${where}.ReplicaSpecifications[${i}]`;
      const o = obj(r, w);
      only(o, ['Region', 'ReadCapacityUnits', 'ReadCapacityAutoScaling'], w);
      const x: Record<string, unknown> = { region: str(o.Region, `${w}.Region`) };
      if (o.ReadCapacityUnits !== undefined) x.readCapacityUnits = num(o.ReadCapacityUnits, `${w}.ReadCapacityUnits`);
      if (o.ReadCapacityAutoScaling !== undefined) x.readCapacityAutoScaling = mapAutoScalingSetting(o.ReadCapacityAutoScaling, `${w}.ReadCapacityAutoScaling`);
      return x;
    });
  }
  if (p.CdcSpecification !== undefined) {
    const w = `${where}.CdcSpecification`;
    const c = obj(p.CdcSpecification, w);
    only(c, ['Status', 'ViewType', 'Tags'], w);
    const cdc: Record<string, unknown> = {};
    if (c.Status !== undefined) cdc.status = str(c.Status, `${w}.Status`);
    if (c.ViewType !== undefined) cdc.viewType = str(c.ViewType, `${w}.ViewType`);
    if (c.Tags !== undefined) cdc.tags = tags(c.Tags, `${w}.Tags`);
    out.cdcSpecification = cdc;
  }
  if (p.WarmThroughput !== undefined) {
    const w = `${where}.WarmThroughput`;
    const o = obj(p.WarmThroughput, w);
    only(o, ['ReadUnitsPerSecond', 'WriteUnitsPerSecond'], w);
    const x: Record<string, unknown> = {};
    if (o.ReadUnitsPerSecond !== undefined) x.readUnitsPerSecond = num(o.ReadUnitsPerSecond, `${w}.ReadUnitsPerSecond`);
    if (o.WriteUnitsPerSecond !== undefined) x.writeUnitsPerSecond = num(o.WriteUnitsPerSecond, `${w}.WriteUnitsPerSecond`);
    out.warmThroughputSpecification = x;
  }
  return out;
}

export interface KmsKeyCall {
  readonly logicalId: string;
  readonly input: Record<string, unknown>;
  readonly pendingWindowInDays: number;
}

function mapKmsKey(props: unknown, logicalId: string): KmsKeyCall {
  const where = `${logicalId}.Properties`;
  const p = props === undefined ? {} : obj(props, where);
  only(p, ['Description', 'KeySpec', 'KeyUsage', 'KeyPolicy', 'PendingWindowInDays'], where);
  const input: Record<string, unknown> = {};
  if (p.Description !== undefined) input.Description = str(p.Description, `${where}.Description`);
  if (p.KeySpec !== undefined) input.KeySpec = str(p.KeySpec, `${where}.KeySpec`);
  if (p.KeyUsage !== undefined) input.KeyUsage = str(p.KeyUsage, `${where}.KeyUsage`);
  if (p.KeyPolicy !== undefined) input.Policy = typeof p.KeyPolicy === 'string' ? p.KeyPolicy : JSON.stringify(obj(p.KeyPolicy, `${where}.KeyPolicy`));
  return { logicalId, input, pendingWindowInDays: p.PendingWindowInDays === undefined ? 7 : num(p.PendingWindowInDays, `${where}.PendingWindowInDays`) };
}

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly input: Record<string, unknown>;
  /** 先に作るもの（参照と DependsOn）。 */
  readonly deps: string[];
}

export interface KeyspacesApiInput {
  readonly kmsKeys: KmsKeyCall[];
  /** 作る順。 */
  readonly calls: ResourceCall[];
}

/** Properties の中の Ref / GetAtt / Fn::Sub が指す論理 ID。 */
function refsIn(v: unknown, out: Set<string> = new Set()): Set<string> {
  if (Array.isArray(v)) {
    v.forEach((x) => refsIn(x, out));
  } else if (isObj(v)) {
    for (const [k, x] of Object.entries(v)) {
      if (k === 'Ref' && typeof x === 'string') out.add(x);
      else if (k === 'Fn::GetAtt') out.add(Array.isArray(x) ? String(x[0]) : String(x).split('.')[0]);
      else if (k === 'Fn::Sub' && typeof x === 'string') for (const m of x.matchAll(/\$\{([^}.!]+)/g)) out.add(m[1]);
      else refsIn(x, out);
    }
  }
  return out;
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const where = `${logicalId}.Properties`;
  const p0 = props === undefined ? {} : obj(props, where);
  const p = resolveValue(p0, resources, where) as Record<string, any>;
  const input = kind === 'keyspace' ? mapKeyspace(p, where, logicalId) : kind === 'type' ? mapType(p, where) : mapTable(p, where, logicalId);
  const deps = [...refsIn(p0)].filter((d) => KIND_OF[resources[d]?.Type] !== undefined);
  return { logicalId, kind, input, deps };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

export function toApiInput(template: any): KeyspacesApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const calls: ResourceCall[] = [];
  const kmsKeys: KmsKeyCall[] = [];
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    const type = String(r.Type);
    if (type === KMS_KEY) { kmsKeys.push(mapKmsKey(r.Properties, id)); continue; }
    const c = mapResource(type, r.Properties, id, resources);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...c.deps, ...dependsOn.filter((d: unknown) => typeof d === 'string' && KIND_OF[resources[d]?.Type] !== undefined)])];
    calls.push({ ...c, deps });
  }
  if (!calls.length) throw new MapperError('no AWS::Cassandra resource');
  return { kmsKeys, calls: topoSort(calls) };
}

function topoSort(calls: ResourceCall[]): ResourceCall[] {
  const byId = new Map(calls.map((c) => [c.logicalId, c]));
  const out: ResourceCall[] = [];
  const done = new Set<string>();
  const pending = [...calls].sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  while (pending.length) {
    const i = pending.findIndex((c) => c.deps.every((d) => done.has(d) || !byId.has(d)));
    if (i < 0) throw new MapperError(`circular references among ${pending.map((c) => c.logicalId).join(', ')}`);
    const [c] = pending.splice(i, 1);
    out.push(c);
    done.add(c.logicalId);
  }
  return out;
}

export function replaceTokens<T>(v: T, values: { kmsid: Record<string, string>; kmsarn: Record<string, string> }): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m, k: 'kmsid' | 'kmsarn', id: string) => {
    const x = values[k][id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly ks: KeyspacesClient; readonly kms: KMSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const ks = new KeyspacesClient(clientConfig(conn));
    localOnly(ks, host);
    const kms = new KMSClient(clientConfig(conn));
    localOnly(kms, host);
    c = { ks, kms };
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** エミュレータが消したばかりのキースペース名と時刻（DELETING の間は同じ名前で作れない）。 */
const recentlyDeleted = new Map<string, number>();

/**
 * キースペースを消す。エミュレータは作成直後の約 0.5 秒（CREATING）は消させない（`is in status CREATING and cannot be
 * deleted until it is ACTIVE`）ので待って繰り返す。消した後も約 0.5 秒は同じ名前で作れない（1.0.1111 で実測、2026-12-16）。
 */
async function deleteKeyspace(c: KeyspacesClient, name: string): Promise<void> {
  for (let i = 0; i < 100; i++) {
    try {
      await c.send(new DeleteKeyspaceCommand({ keyspaceName: name }));
      recentlyDeleted.set(name, Date.now());
      return;
    } catch (e) {
      const se = serviceError(e);
      if (se?.code === 'ResourceNotFoundException') return;
      if (!(se?.code === 'ConflictException' && /CREATING|DELETING|UPDATING/.test(se.message))) throw e;
      await sleep(100);
    }
  }
}

/** CreateKeyspace。消したばかりの名前とぶつかったら、DELETING が終わるまで待って繰り返す。 */
async function createKeyspace(c: KeyspacesClient, input: Record<string, any>): Promise<void> {
  for (let i = 0; ; i++) {
    try {
      await c.send(new CreateKeyspaceCommand(input as any));
      return;
    } catch (e) {
      const se = serviceError(e);
      const t = recentlyDeleted.get(String(input.keyspaceName));
      if (i < 50 && se?.code === 'ConflictException' && t !== undefined && Date.now() - t < 5000) { await sleep(100); continue; }
      throw e;
    }
  }
}

/** 前の呼び出しの取りこぼしを消す（system* 以外のキースペース全部。表と型はキースペースと一緒に消える）。 */
async function wipe(c: KeyspacesClient): Promise<void> {
  let nextToken: string | undefined;
  const names: string[] = [];
  do {
    const r = await c.send(new ListKeyspacesCommand({ nextToken }));
    for (const k of r.keyspaces ?? []) if (k.keyspaceName && !k.keyspaceName.startsWith('system')) names.push(k.keyspaceName);
    nextToken = r.nextToken;
  } while (nextToken);
  for (const n of names) await deleteKeyspace(c, n);
}

const sortBy = <T>(xs: T[], key: (x: T) => string) => [...xs].sort((a, b) => key(a).localeCompare(key(b)));

/**
 * 往復比較用の形: 送った項目のうち Get に同じ形で出るもの。tags は ListTagsForResource で別に比べる。
 * GetTable に出ない autoScalingSpecification / warmThroughputSpecification、自動で埋まる replicaSpecifications /
 * cdcSpecification.tags は比べない。列の順は送った順で戻るとは限らないので名前順に並べる。
 */
export function roundTripView(kind: Kind, input: Record<string, any>): Record<string, unknown> {
  const v = clone(input);
  delete v.tags;
  if (kind === 'keyspace') {
    const spec = v.replicationSpecification;
    delete v.replicationSpecification;
    if (spec?.replicationStrategy !== undefined) v.replicationStrategy = spec.replicationStrategy;
    if (spec?.regionList !== undefined) v.replicationRegions = [...spec.regionList].sort();
    delete v.clientSideTimestamps;
  }
  if (kind === 'table') {
    delete v.autoScalingSpecification;
    delete v.warmThroughputSpecification;
    delete v.replicaSpecifications;
    if (isObj(v.cdcSpecification)) delete v.cdcSpecification.tags;
    const s = v.schemaDefinition;
    if (isObj(s)) {
      s.allColumns = sortBy(s.allColumns ?? [], (c: any) => c.name);
      s.partitionKeys = s.partitionKeys ?? [];
    }
  }
  return v;
}

function readView(kind: Kind, got: any): any {
  const g = clone(got ?? {});
  if (kind === 'keyspace' && Array.isArray(g.replicationRegions)) g.replicationRegions = [...g.replicationRegions].sort();
  if (kind === 'table' && isObj(g.schemaDefinition)) g.schemaDefinition.allColumns = sortBy(g.schemaDefinition.allColumns ?? [], (c: any) => c.name);
  return g;
}

async function getOf(c: KeyspacesClient, kind: Kind, input: Record<string, any>): Promise<any> {
  if (kind === 'keyspace') return c.send(new GetKeyspaceCommand({ keyspaceName: input.keyspaceName }));
  if (kind === 'type') return c.send(new GetTypeCommand({ keyspaceName: input.keyspaceName, typeName: input.typeName }));
  return c.send(new GetTableCommand({ keyspaceName: input.keyspaceName, tableName: input.tableName }));
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: KeyspacesApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.ks;
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const keys: { id: string; days: number }[] = [];
  try {
    await wipe(c);
  } catch (e) {
    return fail('wipe', e);
  }
  try {
    const values = { kmsid: {} as Record<string, string>, kmsarn: {} as Record<string, string> };
    for (const k of input.kmsKeys) {
      try {
        const r = await cs.kms.send(new CreateKeyCommand(k.input as any));
        values.kmsid[k.logicalId] = String(r.KeyMetadata?.KeyId);
        values.kmsarn[k.logicalId] = String(r.KeyMetadata?.Arn);
        keys.push({ id: String(r.KeyMetadata?.KeyId), days: k.pendingWindowInDays });
      } catch (e) {
        return fail(`kms ${k.logicalId}`, e);
      }
    }
    const created: { r: ResourceCall; sent: Record<string, any> }[] = [];
    for (const r of input.calls) {
      let sent: Record<string, any>;
      try {
        sent = replaceTokens(r.input, values);
      } catch (e) {
        return fail('tokens', e);
      }
      try {
        if (r.kind === 'keyspace') await createKeyspace(c, sent);
        else if (r.kind === 'type') await c.send(new CreateTypeCommand(sent as any));
        else await c.send(new CreateTableCommand(sent as any));
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      if (r.kind !== 'keyspace') {
        // 表と型は CREATING が終わるまで待つ（本物と同じく非同期の失敗があり得る）
        let status = '';
        for (let i = 0; i < 100; i++) {
          try {
            status = String((await getOf(c, r.kind, sent)).status ?? '');
          } catch (e) {
            return fail(`get ${r.logicalId}`, e);
          }
          if (status !== 'CREATING') break;
          await sleep(100);
        }
        if (status === 'CREATING') return { outcome: 'inconclusive', stage: `wait ${r.logicalId}`, errorMessage: `${r.kind} stayed CREATING` };
        if (status !== 'ACTIVE') return { outcome: 'rejected', errorCode: `${r.kind}Status${status}`, errorMessage: `${r.kind} ${sent.tableName ?? sent.typeName} became ${status} after Create` };
      }
      created.push({ r, sent });
    }
    const mismatches: string[] = [];
    for (const { r, sent } of created) {
      let got: any;
      try {
        got = await getOf(c, r.kind, sent);
      } catch (e) {
        return fail(`get ${r.logicalId}`, e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(r.kind, sent)), canonicalJson(readView(r.kind, got)), `${r.logicalId}.`));
      if (Array.isArray(sent.tags) && got.resourceArn) {
        try {
          const t = (await c.send(new ListTagsForResourceCommand({ resourceArn: got.resourceArn }))).tags ?? [];
          const s = (l: any[]) => JSON.stringify(l.map((x) => [x.key, x.value]).sort());
          if (s(sent.tags) !== s(t)) mismatches.push(`${r.logicalId}.tags: submitted ${s(sent.tags)} != returned ${s(t)}`);
        } catch (e) {
          return fail(`tags ${r.logicalId}`, e);
        }
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    await wipe(c).catch(() => undefined);
    for (const k of keys) await cs.kms.send(new ScheduleKeyDeletionCommand({ KeyId: k.id, PendingWindowInDays: 7 })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする Keyspaces リソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined);
  const differs = (x: string) => JSON.stringify(rs[x]) !== JSON.stringify(fs[x]);
  return [...ids.filter(differs), ...ids.filter((x) => !differs(x))];
}

const propsAt = (template: any, id: string): Record<string, any> => {
  const p = template?.Resources?.[id]?.Properties;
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

/** 列・フィールドの型の代表（組み込み型、コレクション、frozen、UDT、書式の崩れ）。 */
export const COLUMN_TYPES: string[] = [
  'text', 'ascii', 'bigint', 'blob', 'boolean', 'counter', 'date', 'decimal', 'double', 'duration', 'float', 'inet', 'int',
  'smallint', 'time', 'timestamp', 'timeuuid', 'tinyint', 'uuid', 'varchar', 'varint', 'TEXT', 'string',
  'list<int>', 'set<text>', 'map<text, int>', 'map<text,int>', 'tuple<int, text>', 'frozen<list<int>>', 'frozen<tuple<int, text>>',
  'list<list<int>>', 'list<frozen<list<int>>>', 'map<text, list<int>>', 'set<frozen<map<text, int>>>',
  'list<counter>', 'set<counter>', 'frozen<int>', 'frozen<text>', 'list<duration>', 'set<duration>',
  'map<text>', 'list<int', 'list<>', 'list<int, int>', 'map<frozen<list<int>>, int>', 'tuple<int>', 'tuple<>',
  'addr', 'frozen<addr>', 'list<addr>', 'list<frozen<addr>>', 'map<text, frozen<addr>>', 'frozen<undefined_udt>', '',
];
const KEY_COLUMN_TYPES: string[] = ['text', 'int', 'counter', 'duration', 'list<int>', 'frozen<list<int>>', 'set<text>', 'frozen<set<text>>', 'frozen<map<text, int>>', 'tuple<int, text>', 'frozen<tuple<int, text>>', 'blob', 'timeuuid', 'addr', 'frozen<addr>'];

/** 名前の境界（[a-zA-Z0-9][a-zA-Z0-9_]{0,47} とその外側、予約語）。 */
const NAMES48 = ['a', 'ab', 'A', 'a_b', '_a', '1a', 'a-b', 'a b', 'a.b', 'é', 'a'.repeat(48), 'a'.repeat(49), ''];
export const NAMES: Readonly<Record<string, string[]>> = {
  KeyspaceName: [...NAMES48, 'system', 'system_x', 'System', 'keyspace', 'table', 'select', 'cdkpf_x'],
  TableName: [...NAMES48, 'table', 'select', 'counter', 'system', 'tt'],
  TypeName: [...NAMES48, 'set', 'list', 'map', 'text', 'int', 'frozen', 'tuple', 'counter', 'duration', 'select', 'key', 'a'.repeat(128), 'a'.repeat(129)],
  ColumnName: [...NAMES48, 'select', 'key', 'token', 'ttl', 'writetime', 'TEXT'],
  FieldName: [...NAMES48, 'select', 'key', 'a'.repeat(128), 'a'.repeat(129)],
};

/** 列挙の兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  Mode: ['PROVISIONED', 'ON_DEMAND', 'PAY_PER_REQUEST', 'on_demand', ''],
  EncryptionType: ['AWS_OWNED_KMS_KEY', 'CUSTOMER_MANAGED_KMS_KEY', 'aws_owned_kms_key', ''],
  ReplicationStrategy: ['SINGLE_REGION', 'MULTI_REGION', 'single_region', ''],
  OrderBy: ['ASC', 'DESC', 'asc', ''],
  Status: ['ENABLED', 'DISABLED', 'enabled', ''],
  ViewType: ['NEW_IMAGE', 'OLD_IMAGE', 'KEYS_ONLY', 'NEW_AND_OLD_IMAGES', 'new_image', ''],
  Region: ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-northeast-1', 'cn-north-1', 'us-gov-west-1', 'us-east-2', 'xx-east-1', ''],
};
/** 数値の項目ごとの境界。 */
const BOUNDS: Record<string, number[]> = {
  DefaultTimeToLive: [-1, 0, 1, 630720000, 630720001],
  TargetValue: [9, 10, 90, 91, 0, 100],
  MinimumUnits: [0, 1, 40000, 40001],
  MaximumUnits: [0, 1, 40000, 40001],
  ReadCapacityUnits: [0, 1, 40000, 40001, 80000, 80001],
  WriteCapacityUnits: [0, 1, 40000, 40001, 80000, 80001],
  ScaleInCooldown: [-1, 0, 1, 3600],
  ScaleOutCooldown: [-1, 0, 1, 3600],
  ReadUnitsPerSecond: [0, 1, 12000, 40000, 40001],
  WriteUnitsPerSecond: [0, 1, 4000, 40000, 40001],
};

function numberSamples(v: number, key: string): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, ...(BOUNDS[key] ?? [])])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'number') for (const n of numberSamples(v, key)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const names = NAMES[key];
    if (names) for (const e of names) if (e !== v) yield ['name', setAt(base, at, e)];
    if (key === 'ColumnType' || key === 'FieldType') {
      const keyCol = at[0] === 'PartitionKeyColumns' || at[0] === 'ClusteringKeyColumns';
      for (const e of keyCol ? KEY_COLUMN_TYPES : COLUMN_TYPES) if (e !== v) yield ['column-type', setAt(base, at, e)];
    }
    if (typeof v === 'string' && v !== '' && !enums && !names && key !== 'ColumnType' && key !== 'FieldType') yield ['empty-string', setAt(base, at, '')];
  }
}

const AS = (min: number, max: number, target: number) => ({
  MinimumUnits: min,
  MaximumUnits: max,
  ScalingPolicy: { TargetTrackingScalingPolicyConfiguration: { TargetValue: target } },
});
const PROV = { Mode: 'PROVISIONED', ProvisionedThroughput: { ReadCapacityUnits: 1, WriteCapacityUnits: 1 } };

/** 項目を足す（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Record<Kind, [Path, unknown[]][]>> = {
  keyspace: [
    [['ReplicationSpecification'], [
      { ReplicationStrategy: 'SINGLE_REGION' },
      { ReplicationStrategy: 'MULTI_REGION' },
      { ReplicationStrategy: 'SINGLE_REGION', RegionList: ['us-east-1', 'us-west-2'] },
      { ReplicationStrategy: 'MULTI_REGION', RegionList: ['us-east-1'] },
      { ReplicationStrategy: 'MULTI_REGION', RegionList: ['us-east-1', 'us-west-2'] },
      { ReplicationStrategy: 'MULTI_REGION', RegionList: ['us-west-2', 'eu-west-1'] },
      { ReplicationStrategy: 'MULTI_REGION', RegionList: ['us-east-1', 'us-east-1'] },
      { ReplicationStrategy: 'MULTI_REGION', RegionList: ['us-east-1', 'us-gov-west-1'] },
      { ReplicationStrategy: 'MULTI_REGION', RegionList: ['us-east-1', 'cn-north-1'] },
      { ReplicationStrategy: 'MULTI_REGION', RegionList: ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-northeast-1', 'ap-southeast-1', 'ap-southeast-2', 'eu-central-1'] },
      {},
    ]],
    [['ClientSideTimestampsEnabled'], [true, false]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }], [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }]]],
  ],
  type: [
    [['Fields'], [[], [{ FieldName: 'ff', FieldType: 'text' }, { FieldName: 'ff', FieldType: 'int' }]]],
  ],
  table: [
    [['BillingMode'], [
      { Mode: 'ON_DEMAND' }, { Mode: 'PROVISIONED' }, PROV, { Mode: 'ON_DEMAND', ProvisionedThroughput: { ReadCapacityUnits: 1, WriteCapacityUnits: 1 } },
      { Mode: 'PROVISIONED', ProvisionedThroughput: { ReadCapacityUnits: 0, WriteCapacityUnits: 1 } },
    ]],
    [['EncryptionSpecification'], [
      { EncryptionType: 'AWS_OWNED_KMS_KEY' }, { EncryptionType: 'CUSTOMER_MANAGED_KMS_KEY' },
      { EncryptionType: 'AWS_OWNED_KMS_KEY', KmsKeyIdentifier: 'arn:aws:kms:us-east-1:000000000000:key/11111111-2222-3333-4444-555555555555' },
    ]],
    [['DefaultTimeToLive'], [0, 1, 630720000, 630720001, -1]],
    [['PointInTimeRecoveryEnabled'], [true, false]],
    [['ClientSideTimestampsEnabled'], [true, false]],
    [['ClusteringKeyColumns'], [
      [{ Column: { ColumnName: 'ck', ColumnType: 'int' }, OrderBy: 'DESC' }],
      [{ Column: { ColumnName: 'ck', ColumnType: 'int' } }],
      [{ Column: { ColumnName: 'ck', ColumnType: 'list<int>' } }],
      [{ Column: { ColumnName: 'ck', ColumnType: 'counter' } }],
      [{ Column: { ColumnName: 'id', ColumnType: 'int' } }],
    ]],
    [['RegularColumns'], [
      [{ ColumnName: 'cn', ColumnType: 'counter' }],
      [{ ColumnName: 'cn', ColumnType: 'counter' }, { ColumnName: 'nm', ColumnType: 'text' }],
      [{ ColumnName: 'nm', ColumnType: 'text' }, { ColumnName: 'nm', ColumnType: 'int' }],
      [{ ColumnName: 'id', ColumnType: 'text' }],
      [],
    ]],
    [['CdcSpecification'], [{ Status: 'ENABLED' }, { Status: 'ENABLED', ViewType: 'KEYS_ONLY' }, { Status: 'DISABLED', ViewType: 'NEW_IMAGE' }, { Status: 'DISABLED' }]],
    [['WarmThroughput'], [{ ReadUnitsPerSecond: 12000, WriteUnitsPerSecond: 4000 }, { ReadUnitsPerSecond: 1 }, { WriteUnitsPerSecond: 40001 }]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }]]],
    [['AutoScalingSpecifications'], [
      { WriteCapacityAutoScaling: AS(1, 1, 50) }, { ReadCapacityAutoScaling: AS(1, 10, 70) }, { WriteCapacityAutoScaling: AS(2, 1, 50) },
      { WriteCapacityAutoScaling: AS(1, 1, 9) }, { WriteCapacityAutoScaling: { AutoScalingDisabled: true } },
    ]],
    [['ReplicaSpecifications'], [[{ Region: 'us-west-2' }], [{ Region: 'us-west-2', ReadCapacityUnits: 1 }], [{ Region: 'us-east-1' }]]],
  ],
};

function* gAdds(kind: Kind, base: P): Gen {
  for (const [at, vals] of ADDS[kind]) {
    if (getAt(base, at) !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, at, v)];
  }
  // PROVISIONED に切り替えてから足す（自動スケーリングとレプリカの読み取り容量は PROVISIONED 前提）
  if (kind === 'table' && base.BillingMode === undefined) {
    const prov = setAt(base, ['BillingMode'], PROV);
    yield ['add', setAt(prov, ['AutoScalingSpecifications'], { WriteCapacityAutoScaling: AS(1, 1, 50) })];
    yield ['add', setAt(prov, ['AutoScalingSpecifications'], { WriteCapacityAutoScaling: AS(2, 1, 50) })];
    yield ['add', setAt(prov, ['AutoScalingSpecifications'], { WriteCapacityAutoScaling: AS(1, 1, 9) })];
    yield ['add', setAt(prov, ['AutoScalingSpecifications'], { ReadCapacityAutoScaling: AS(1, 1, 91) })];
    yield ['add', setAt(prov, ['DefaultTimeToLive'], 630720001)];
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
  for (const [at] of nodes(fail)) {
    const v = getAt(fail, at);
    if (getAt(base, at) === undefined && (intrinsic(v) || Array.isArray(v) || isObj(v))) yield ['fail-diff', setAt(base, at, v)];
  }
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const cassandra: ApiFamily = {
  name: 'cassandra',
  resourceTypes: [...Object.keys(KIND_OF), KMS_KEY],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-cassandra-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = targetsOf(pass, fail);
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (!ft || ft.Type !== pass.Resources[id].Type) continue;
      for (const [kind, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gValues, gAdds.bind(null, kind), gOmission, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of targetsOf(template)) {
      const props = propsAt(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
