/**
 * emulator-sweep の S3 レプリケーション ファミリー（AWS::S3::Bucket の ReplicationConfiguration -> PutBucketReplication）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートを「エミュレータで作る前提リソース + PutBucketReplication の入力」
 * という計画（ReplicationPlan）に写し、その計画どおりにエミュレータで作ってから叩く:
 *   - ReplicationConfiguration.Role の Fn::GetAtt [<AWS::IAM::Role>, Arn] -> IAM CreateRole（信頼ポリシーはそのまま）
 *   - Destination.Bucket の Fn::GetAtt [<AWS::S3::Bucket>, Arn] -> CreateBucket（+ その VersioningConfiguration）
 *   - EncryptionConfiguration.ReplicaKmsKeyID の Fn::GetAtt [<AWS::KMS::Key>, Arn] -> KMS CreateKey
 *   - Destination.Account の Ref AWS::AccountId -> エミュレータのアカウント（STS GetCallerIdentity）
 *   - レプリケーション元バケットの VersioningConfiguration -> PutBucketVersioning（PutBucketReplication の前）
 * 文字列リテラルはそのまま送る（バケット名だけの Destination.Bucket など）。それ以外の組み込み関数、未知のプロパティ、
 * 計画に乗らないリソース（SQS、Lambda、カスタムリソースなど）は MapperError。黙って捨てると、送っていない入力を
 * エミュレータが「受理した」ことになる。
 *
 * IAM / KMS / STS は SDK クライアントを devDependency に足さず、ここで SigV4 署名した素の HTTPS で叩く
 * （送信先は接続の 127.0.0.1 だけで、それ以外のホストは送信前に拒否する）。
 */
import { createHash, createHmac, randomBytes } from 'crypto';
import * as https from 'https';
// scripts/ は開発時だけ走る（client-s3 は list-refresh テスト用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateBucketCommand,
  DeleteBucketCommand,
  GetBucketReplicationCommand,
  PutBucketReplicationCommand,
  PutBucketVersioningCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- plan (template -> emulator resources + API input)

/** テンプレートから作る前提リソースと PutBucketReplication の入力。ARN とアカウントはトークンで、call が解決する。 */
export interface ReplicationPlan {
  /** レプリケーション元バケットの VersioningConfiguration.Status（無ければ PutBucketVersioning を呼ばない）。 */
  readonly sourceVersioning?: string;
  /** 参照された宛先バケット（論理 ID -> VersioningConfiguration.Status）。 */
  readonly buckets: Record<string, { versioning?: string }>;
  /** 参照された IAM ロール（論理 ID -> 信頼ポリシー）。 */
  readonly roles: Record<string, { assumeRolePolicyDocument: unknown }>;
  /** 参照された KMS キー（論理 ID -> キーポリシー）。 */
  readonly keys: Record<string, { keyPolicy?: unknown }>;
  /** PutBucketReplication の ReplicationConfiguration。 */
  readonly replication: { Role: string; Rules: Record<string, unknown>[] };
}

/** トークン（call が実体に置き換える）。`cdkpf:` で始まるリテラルは無い前提（fixture にも変異体にも出ない）。 */
export const TOKEN = {
  bucket: (id: string) => `cdkpf:bucket/${id}`,
  source: 'cdkpf:bucket/@source',
  role: (id: string) => `cdkpf:role/${id}`,
  key: (id: string) => `cdkpf:key/${id}`,
  account: 'cdkpf:account',
};

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') {
    if (v.startsWith('cdkpf:')) throw new MapperError(`${where}: literal collides with the mapper's tokens: ${v}`);
    return v;
  }
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

function status(v: unknown, where: string): { Status: string } {
  const o = obj(v, where);
  only(o, ['Status'], where);
  return { Status: str(o.Status, `${where}.Status`) };
}

function versioningStatus(props: Record<string, any>, where: string): string | undefined {
  if (props.VersioningConfiguration === undefined) return undefined;
  return status(props.VersioningConfiguration, `${where}.VersioningConfiguration`).Status;
}

/** Fn::GetAtt [X, Arn] / "X.Arn" の X。それ以外は undefined。 */
function getAttArn(v: unknown): string | undefined {
  if (!isObj(v) || Object.keys(v).length !== 1 || !('Fn::GetAtt' in v)) return undefined;
  const g = v['Fn::GetAtt'];
  if (Array.isArray(g) && g.length === 2 && typeof g[0] === 'string' && g[1] === 'Arn') return g[0];
  if (typeof g === 'string' && /^[A-Za-z0-9]+\.Arn$/.test(g)) return g.slice(0, -4);
  return undefined;
}

interface Ctx {
  readonly resources: Record<string, any>;
  readonly sourceId: string;
  readonly plan: { buckets: ReplicationPlan['buckets']; roles: ReplicationPlan['roles']; keys: ReplicationPlan['keys'] };
}

function resourceOf(ctx: Ctx, id: string, type: string, where: string): Record<string, any> {
  const r = ctx.resources[id];
  if (!isObj(r)) throw new MapperError(`${where}: Fn::GetAtt to unknown resource ${id}`);
  if (r.Type !== type) throw new MapperError(`${where}: Fn::GetAtt to ${id} of type ${r.Type}, expected ${type}`);
  only(r, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], `Resources.${id}`);
  return isObj(r.Properties) ? r.Properties : {};
}

function bucketRef(ctx: Ctx, v: unknown, where: string): string {
  const id = getAttArn(v);
  if (id === undefined) return str(v, where);
  if (id === ctx.sourceId) return TOKEN.source;
  const props = resourceOf(ctx, id, 'AWS::S3::Bucket', where);
  only(props, ['VersioningConfiguration'], `Resources.${id}.Properties`);
  ctx.plan.buckets[id] = { versioning: versioningStatus(props, `Resources.${id}.Properties`) };
  return TOKEN.bucket(id);
}

function roleRef(ctx: Ctx, v: unknown, where: string): string {
  const id = getAttArn(v);
  if (id === undefined) return str(v, where);
  const props = resourceOf(ctx, id, 'AWS::IAM::Role', where);
  only(props, ['AssumeRolePolicyDocument'], `Resources.${id}.Properties`);
  if (!isObj(props.AssumeRolePolicyDocument)) throw new MapperError(`Resources.${id}.Properties.AssumeRolePolicyDocument: not an object`);
  ctx.plan.roles[id] = { assumeRolePolicyDocument: policyDoc(props.AssumeRolePolicyDocument, `Resources.${id}.Properties.AssumeRolePolicyDocument`) };
  return TOKEN.role(id);
}

function keyRef(ctx: Ctx, v: unknown, where: string): string {
  const id = getAttArn(v);
  if (id === undefined) return str(v, where);
  const props = resourceOf(ctx, id, 'AWS::KMS::Key', where);
  // PendingWindowInDays は削除時の待ち日数だけで、PutBucketReplication には効かない
  only(props, ['KeyPolicy', 'PendingWindowInDays', 'Description', 'EnableKeyRotation'], `Resources.${id}.Properties`);
  ctx.plan.keys[id] = props.KeyPolicy === undefined ? {} : { keyPolicy: policyDoc(props.KeyPolicy, `Resources.${id}.Properties.KeyPolicy`) };
  return TOKEN.key(id);
}

/** ポリシー文書の中のアカウントの置き場（call が JSON 文字列の中で置き換える）。 */
export const ACCOUNT_IN_POLICY = '{{cdkpf:account}}';
const PSEUDO: Record<string, string> = { 'AWS::AccountId': ACCOUNT_IN_POLICY, 'AWS::Partition': 'aws', 'AWS::Region': 'us-east-1', 'AWS::URLSuffix': 'amazonaws.com' };

/**
 * 信頼ポリシー / キーポリシーの中の擬似パラメータ（Ref と、擬似パラメータだけの Fn::Sub）を解く。
 * それ以外の組み込み関数は MapperError（解けない値を黙って送らない）。
 */
export function policyDoc(v: unknown, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => policyDoc(x, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    const p = PSEUDO[String(v.Ref)];
    if (p === undefined) throw new MapperError(`${where}: Ref ${JSON.stringify(v.Ref)} is not a pseudo parameter`);
    return p;
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub' && typeof v['Fn::Sub'] === 'string') {
    return v['Fn::Sub'].replace(/\$\{([^}]*)\}/g, (_m: string, name: string) => {
      const p = PSEUDO[name];
      if (p === undefined) throw new MapperError(`${where}: Fn::Sub references \${${name}}, not a pseudo parameter`);
      return p;
    });
  }
  const intrinsic = keys.find((k) => k === 'Ref' || k.startsWith('Fn::'));
  if (intrinsic) throw new MapperError(`${where}: ${intrinsic} cannot be resolved by the mapper`);
  return Object.fromEntries(keys.map((k) => [k, policyDoc(v[k], `${where}.${k}`)]));
}

function accountRef(v: unknown, where: string): string {
  if (isObj(v) && Object.keys(v).length === 1 && v.Ref === 'AWS::AccountId') return TOKEN.account;
  return str(v, where);
}

function filter(f: unknown, where: string): Record<string, unknown> {
  const o = obj(f, where);
  only(o, ['Prefix', 'TagFilter', 'And'], where);
  const tag = (t: unknown, w: string) => {
    const x = obj(t, w);
    only(x, ['Key', 'Value'], w);
    return { Key: str(x.Key, `${w}.Key`), Value: str(x.Value, `${w}.Value`) };
  };
  // CloudFormation の Filter は 3 つの択一だが、複数書いたら複数のまま API に渡す（判定は API に任せる）
  const out: Record<string, unknown> = {};
  if (o.Prefix !== undefined) out.Prefix = str(o.Prefix, `${where}.Prefix`);
  if (o.TagFilter !== undefined) out.Tag = tag(o.TagFilter, `${where}.TagFilter`);
  if (o.And !== undefined) {
    const w = `${where}.And`;
    const a = obj(o.And, w);
    only(a, ['Prefix', 'TagFilters'], w);
    const and: Record<string, unknown> = {};
    if (a.Prefix !== undefined) and.Prefix = str(a.Prefix, `${w}.Prefix`);
    if (a.TagFilters !== undefined) {
      if (!Array.isArray(a.TagFilters)) throw new MapperError(`${w}.TagFilters: not a list`);
      and.Tags = a.TagFilters.map((t: unknown, i: number) => tag(t, `${w}.TagFilters[${i}]`));
    }
    out.And = and;
  }
  return out;
}

function minutes(v: unknown, where: string): { Minutes: number } {
  const o = obj(v, where);
  only(o, ['Minutes'], where);
  return { Minutes: int(o.Minutes, `${where}.Minutes`) };
}

function destination(ctx: Ctx, d: unknown, where: string): Record<string, unknown> {
  const o = obj(d, where);
  only(o, ['Bucket', 'Account', 'StorageClass', 'AccessControlTranslation', 'EncryptionConfiguration', 'ReplicationTime', 'Metrics'], where);
  const out: Record<string, unknown> = { Bucket: bucketRef(ctx, o.Bucket, `${where}.Bucket`) };
  if (o.Account !== undefined) out.Account = accountRef(o.Account, `${where}.Account`);
  if (o.StorageClass !== undefined) out.StorageClass = str(o.StorageClass, `${where}.StorageClass`);
  if (o.AccessControlTranslation !== undefined) {
    const w = `${where}.AccessControlTranslation`;
    const a = obj(o.AccessControlTranslation, w);
    only(a, ['Owner'], w);
    out.AccessControlTranslation = { Owner: str(a.Owner, `${w}.Owner`) };
  }
  if (o.EncryptionConfiguration !== undefined) {
    const w = `${where}.EncryptionConfiguration`;
    const e = obj(o.EncryptionConfiguration, w);
    only(e, ['ReplicaKmsKeyID'], w);
    out.EncryptionConfiguration = { ReplicaKmsKeyID: keyRef(ctx, e.ReplicaKmsKeyID, `${w}.ReplicaKmsKeyID`) };
  }
  if (o.ReplicationTime !== undefined) {
    const w = `${where}.ReplicationTime`;
    const r = obj(o.ReplicationTime, w);
    only(r, ['Status', 'Time'], w);
    out.ReplicationTime = { Status: str(r.Status, `${w}.Status`), Time: minutes(r.Time, `${w}.Time`) };
  }
  if (o.Metrics !== undefined) {
    const w = `${where}.Metrics`;
    const m = obj(o.Metrics, w);
    only(m, ['Status', 'EventThreshold'], w);
    const metrics: Record<string, unknown> = { Status: str(m.Status, `${w}.Status`) };
    if (m.EventThreshold !== undefined) metrics.EventThreshold = minutes(m.EventThreshold, `${w}.EventThreshold`);
    out.Metrics = metrics;
  }
  return out;
}

function rule(ctx: Ctx, r: unknown, where: string): Record<string, unknown> {
  const o = obj(r, where);
  only(o, ['Id', 'Priority', 'Prefix', 'Filter', 'Status', 'DeleteMarkerReplication', 'Destination', 'SourceSelectionCriteria'], where);
  const out: Record<string, unknown> = {};
  if (o.Id !== undefined) out.ID = str(o.Id, `${where}.Id`);
  if (o.Priority !== undefined) out.Priority = int(o.Priority, `${where}.Priority`);
  if (o.Prefix !== undefined) out.Prefix = str(o.Prefix, `${where}.Prefix`);
  if (o.Filter !== undefined) out.Filter = filter(o.Filter, `${where}.Filter`);
  out.Status = str(o.Status, `${where}.Status`);
  if (o.DeleteMarkerReplication !== undefined) out.DeleteMarkerReplication = status(o.DeleteMarkerReplication, `${where}.DeleteMarkerReplication`);
  if (o.Destination === undefined) throw new MapperError(`${where}: no Destination`);
  out.Destination = destination(ctx, o.Destination, `${where}.Destination`);
  if (o.SourceSelectionCriteria !== undefined) {
    const w = `${where}.SourceSelectionCriteria`;
    const s = obj(o.SourceSelectionCriteria, w);
    only(s, ['SseKmsEncryptedObjects', 'ReplicaModifications'], w);
    const ssc: Record<string, unknown> = {};
    if (s.SseKmsEncryptedObjects !== undefined) ssc.SseKmsEncryptedObjects = status(s.SseKmsEncryptedObjects, `${w}.SseKmsEncryptedObjects`);
    if (s.ReplicaModifications !== undefined) ssc.ReplicaModifications = status(s.ReplicaModifications, `${w}.ReplicaModifications`);
    out.SourceSelectionCriteria = ssc;
  }
  return out;
}

/** ReplicationConfiguration を持つ唯一のリソースの論理 ID。 */
export function sourceIdOf(template: any): string {
  const ids = Object.entries<any>(template?.Resources ?? {})
    .filter(([, r]) => isObj(r?.Properties) && 'ReplicationConfiguration' in r.Properties).map(([id]) => id);
  if (ids.length !== 1) throw new MapperError(`expected exactly one resource with a ReplicationConfiguration, found ${ids.length}`);
  return ids[0];
}

/** 計画に乗らなくても PutBucketReplication に効かないので許すリソース（参照されなければ作らない）。 */
const INERT_TYPES = ['AWS::IAM::Role', 'AWS::KMS::Key', 'AWS::S3::Bucket'];

/** CloudFormation テンプレート -> ReplicationPlan。 */
export function mapTemplate(template: any): ReplicationPlan {
  const resources: Record<string, any> = obj(template?.Resources, 'Resources');
  const sourceId = sourceIdOf(template);
  const src = resources[sourceId];
  if (src.Type !== 'AWS::S3::Bucket') throw new MapperError(`Resources.${sourceId}: ${src.Type} is not AWS::S3::Bucket`);
  only(src, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], `Resources.${sourceId}`);
  const props = obj(src.Properties, `Resources.${sourceId}.Properties`);
  only(props, ['VersioningConfiguration', 'ReplicationConfiguration'], `Resources.${sourceId}.Properties`);
  const ctx: Ctx = { resources, sourceId, plan: { buckets: {}, roles: {}, keys: {} } };
  const w = `Resources.${sourceId}.Properties.ReplicationConfiguration`;
  const rc = obj(props.ReplicationConfiguration, w);
  only(rc, ['Role', 'Rules'], w);
  const role = roleRef(ctx, rc.Role, `${w}.Role`);
  if (!Array.isArray(rc.Rules)) throw new MapperError(`${w}.Rules: not a list`);
  const rules = rc.Rules.map((r: unknown, i: number) => rule(ctx, r, `Rules[${i}]`));
  const used = new Set([sourceId, ...Object.keys(ctx.plan.buckets), ...Object.keys(ctx.plan.roles), ...Object.keys(ctx.plan.keys)]);
  for (const [id, r] of Object.entries<any>(resources)) {
    if (!used.has(id) && !INERT_TYPES.includes(r?.Type)) throw new MapperError(`Resources.${id}: ${r?.Type} cannot be expressed as an emulator prerequisite`);
  }
  return {
    ...(props.VersioningConfiguration !== undefined ? { sourceVersioning: versioningStatus(props, `Resources.${sourceId}.Properties`) } : {}),
    ...ctx.plan,
    replication: { Role: role, Rules: rules },
  };
}

// ---------------------------------------------------------------- template helpers

/** レプリケーション元バケットの Properties を書き換えた複製。 */
function editSource(template: any, f: (props: any) => void): any {
  const t = clone(template);
  f(t.Resources[sourceIdOf(t)].Properties);
  return t;
}

const rulesOf = (template: any): any[] => template.Resources[sourceIdOf(template)].Properties.ReplicationConfiguration.Rules;

/** Destination.Bucket が Fn::GetAtt で指すバケットの論理 ID（最初のルール）。 */
function destIdOf(template: any): string | undefined {
  for (const r of rulesOf(template)) {
    const id = getAttArn(r?.Destination?.Bucket);
    if (id && template.Resources[id]?.Type === 'AWS::S3::Bucket') return id;
  }
  return undefined;
}

// ---------------------------------------------------------------- mutants

type Gen = Iterable<Mutant>;
const editRule = (template: any, ri: number, f: (r: any) => void): any => editSource(template, (p) => f(p.ReplicationConfiguration.Rules[ri]));
const editRules = (template: any, f: (rs: any[]) => void): any => editSource(template, (p) => f(p.ReplicationConfiguration.Rules));

const RULE_OMITTABLE = ['Id', 'Priority', 'Prefix', 'Filter', 'DeleteMarkerReplication', 'SourceSelectionCriteria'];
const DEST_OMITTABLE = ['Account', 'StorageClass', 'AccessControlTranslation', 'EncryptionConfiguration', 'ReplicationTime', 'Metrics'];
const STORAGE_CLASSES = ['STANDARD', 'REDUCED_REDUNDANCY', 'STANDARD_IA', 'ONEZONE_IA', 'INTELLIGENT_TIERING', 'GLACIER',
  'DEEP_ARCHIVE', 'GLACIER_IR', 'OUTPOSTS', 'EXPRESS_ONEZONE'];
const PRIORITIES = [-1, 0, 1, 2, 1000, 2147483647];
const MINUTES = [0, 1, 14, 15, 16, 30, 60];
const TAG = { Key: 'env', Value: 'prod' };

function* gOmission(base: any): Gen {
  for (const [ri, r] of rulesOf(base).entries()) {
    for (const f of RULE_OMITTABLE) if (f in r) yield ['omission', editRule(base, ri, (x) => { delete x[f]; })];
    for (const f of DEST_OMITTABLE) if (f in (r.Destination ?? {})) yield ['omission', editRule(base, ri, (x) => { delete x.Destination[f]; })];
    if (isObj(r.Destination?.Metrics) && 'EventThreshold' in r.Destination.Metrics) {
      yield ['omission', editRule(base, ri, (x) => { delete x.Destination.Metrics.EventThreshold; })];
    }
  }
  if ('VersioningConfiguration' in base.Resources[sourceIdOf(base)].Properties) {
    yield ['versioning', editSource(base, (p) => { delete p.VersioningConfiguration; })];
  }
  const dest = destIdOf(base);
  if (dest && 'VersioningConfiguration' in (base.Resources[dest].Properties ?? {})) {
    const t = clone(base); delete t.Resources[dest].Properties.VersioningConfiguration; yield ['versioning', t];
  }
}

function* gVersioning(base: any): Gen {
  for (const s of ['Enabled', 'Suspended']) {
    yield ['versioning', editSource(base, (p) => { p.VersioningConfiguration = { Status: s }; })];
    const dest = destIdOf(base);
    if (dest) {
      const t = clone(base); t.Resources[dest].Properties = { ...t.Resources[dest].Properties ?? {}, VersioningConfiguration: { Status: s } };
      yield ['versioning', t];
    }
  }
}

function* gStatus(base: any): Gen {
  const flip = (s: unknown) => (s === 'Enabled' ? 'Disabled' : 'Enabled');
  for (const [ri, r] of rulesOf(base).entries()) {
    yield ['status-flip', editRule(base, ri, (x) => { x.Status = flip(x.Status); })];
    if (r.DeleteMarkerReplication) yield ['status-flip', editRule(base, ri, (x) => { x.DeleteMarkerReplication.Status = flip(x.DeleteMarkerReplication.Status); })];
    if (r.Destination?.ReplicationTime) yield ['status-flip', editRule(base, ri, (x) => { x.Destination.ReplicationTime.Status = flip(x.Destination.ReplicationTime.Status); })];
    if (r.Destination?.Metrics) yield ['status-flip', editRule(base, ri, (x) => { x.Destination.Metrics.Status = flip(x.Destination.Metrics.Status); })];
    if (r.SourceSelectionCriteria?.SseKmsEncryptedObjects) {
      yield ['status-flip', editRule(base, ri, (x) => { x.SourceSelectionCriteria.SseKmsEncryptedObjects.Status = flip(x.SourceSelectionCriteria.SseKmsEncryptedObjects.Status); })];
    }
  }
}

function* gNumeric(base: any): Gen {
  for (const [ri, r] of rulesOf(base).entries()) {
    if ('Priority' in r) for (const p of PRIORITIES) if (p !== r.Priority) yield ['numeric-boundary', editRule(base, ri, (x) => { x.Priority = p; })];
    for (const m of MINUTES) {
      if (r.Destination?.ReplicationTime?.Time) yield ['numeric-boundary', editRule(base, ri, (x) => { x.Destination.ReplicationTime.Time.Minutes = m; })];
      if (r.Destination?.Metrics?.EventThreshold) yield ['numeric-boundary', editRule(base, ri, (x) => { x.Destination.Metrics.EventThreshold.Minutes = m; })];
    }
  }
}

function* gStorageClass(base: any): Gen {
  for (const c of STORAGE_CLASSES) yield ['storage-class', editRule(base, 0, (x) => { x.Destination.StorageClass = c; })];
}

/** V1（ルール直下の Prefix）と V2（Filter / Priority / DeleteMarkerReplication）の形の入れ替え。 */
function* gSchema(base: any): Gen {
  const r0 = rulesOf(base)[0];
  const prefix = r0.Filter?.Prefix ?? r0.Prefix ?? '';
  const v2 = { Priority: 1, DeleteMarkerReplication: { Status: 'Disabled' } };
  const reshape = (f: (x: any) => void) => editRule(base, 0, (x) => {
    for (const k of ['Prefix', 'Filter', 'Priority', 'DeleteMarkerReplication']) delete x[k];
    f(x);
  });
  yield ['schema-form', reshape((x) => { x.Prefix = prefix; })];
  yield ['schema-form', reshape((x) => { Object.assign(x, v2, { Filter: { Prefix: prefix } }); })];
  yield ['schema-form', reshape((x) => { Object.assign(x, { Filter: { Prefix: prefix } }); })];
  yield ['schema-form', reshape((x) => { Object.assign(x, { Priority: 1, Filter: { Prefix: prefix } }); })];
  yield ['schema-form', reshape((x) => { Object.assign(x, { DeleteMarkerReplication: { Status: 'Disabled' }, Filter: { Prefix: prefix } }); })];
  yield ['schema-form', reshape((x) => { Object.assign(x, v2, { Prefix: prefix, Filter: { Prefix: prefix } }); })];
  yield ['schema-form', reshape((x) => { Object.assign(x, v2, { Prefix: prefix }); })];
  yield ['schema-form', reshape((x) => { Object.assign(x, v2, { Filter: {} }); })];
  yield ['schema-form', reshape((x) => { Object.assign(x, { Priority: 1, Prefix: prefix }); })];
  yield ['schema-form', reshape((x) => { Object.assign(x, { DeleteMarkerReplication: { Status: 'Disabled' }, Prefix: prefix }); })];
}

function* gFilter(base: any): Gen {
  const r0 = rulesOf(base)[0];
  const prefix = r0.Filter?.Prefix ?? r0.Prefix ?? 'logs/';
  const filters: any[] = [
    { Prefix: '' },
    { TagFilter: TAG },
    { And: { Prefix: prefix, TagFilters: [TAG] } },
    { And: { TagFilters: [TAG] } },
    { And: { Prefix: prefix } },
    { And: { TagFilters: [TAG, { Key: 'team', Value: 'core' }] } },
    { And: { TagFilters: [TAG, { Key: 'env', Value: 'dev' }] } },
    { And: {} },
    { Prefix: prefix, TagFilter: TAG },
  ];
  for (const f of filters) {
    for (const dmr of ['Disabled', 'Enabled']) {
      yield ['filter-shape', editRule(base, 0, (x) => {
        delete x.Prefix;
        x.Filter = clone(f);
        x.Priority = x.Priority ?? 1;
        x.DeleteMarkerReplication = { Status: dmr };
      })];
    }
  }
}

function* gDuplication(base: any): Gen {
  const rs = rulesOf(base);
  yield ['duplication', editRules(base, (x) => { x.push(clone(x[0])); })];
  yield ['duplication', editRules(base, (x) => {
    const d = clone(x[0]);
    if ('Priority' in d) d.Priority = Math.max(...x.map((r) => Number(r.Priority ?? 0))) + 1;
    if (d.Filter && 'Prefix' in d.Filter) d.Filter.Prefix = `${d.Filter.Prefix}dup/`; else if ('Prefix' in d) d.Prefix = `${d.Prefix}dup/`;
    x.push(d);
  })];
  yield ['duplication', editRules(base, (x) => {
    const d = clone(x[0]);
    d.Id = 'same'; x[0].Id = 'same';
    if ('Priority' in d) d.Priority = Number(d.Priority) + 100;
    x.push(d);
  })];
  // V1 のルールと V2 のルールを同じ設定に混ぜる
  yield ['duplication', editRules(base, (x) => {
    const d = clone(x[0]);
    for (const k of ['Prefix', 'Filter', 'Priority', 'DeleteMarkerReplication']) delete d[k];
    if ('Filter' in x[0] || 'Priority' in x[0]) d.Prefix = 'v1/';
    else Object.assign(d, { Priority: 5, Filter: { Prefix: 'v2/' }, DeleteMarkerReplication: { Status: 'Disabled' } });
    x.push(d);
  })];
  if (rs.length > 1) yield ['duplication', editRules(base, (x) => { x.splice(1); })];
  yield ['duplication', editRules(base, (x) => { x.splice(0); })];
}

function* gDestination(base: any): Gen {
  const rule0 = (f: (x: any) => void): Mutant => ['destination', editRule(base, 0, f)];
  yield rule0((x) => { x.Destination.Bucket = 'dest-bucket'; });
  yield rule0((x) => { x.Destination.Bucket = 'arn:aws:s3:::'; });
  yield rule0((x) => { x.Destination.Bucket = { 'Fn::GetAtt': [sourceIdOf(base), 'Arn'] }; });
  yield rule0((x) => { x.Destination.Account = { Ref: 'AWS::AccountId' }; });
  yield rule0((x) => { x.Destination.Account = { Ref: 'AWS::AccountId' }; x.Destination.AccessControlTranslation = { Owner: 'Destination' }; });
  yield rule0((x) => { x.Destination.AccessControlTranslation = { Owner: 'Destination' }; delete x.Destination.Account; });
  yield rule0((x) => { x.Destination.Account = { Ref: 'AWS::AccountId' }; x.Destination.AccessControlTranslation = { Owner: 'Source' }; });
  yield rule0((x) => { x.Destination.Account = '111122223333'; });
  yield rule0((x) => { x.Destination.Account = 'not-an-account'; });
  yield rule0((x) => { x.Destination.ReplicationTime = { Status: 'Enabled', Time: { Minutes: 15 } }; x.Destination.Metrics = { Status: 'Enabled', EventThreshold: { Minutes: 15 } }; });
  yield rule0((x) => { x.Destination.ReplicationTime = { Status: 'Enabled', Time: { Minutes: 15 } }; delete x.Destination.Metrics; });
  yield rule0((x) => { x.Destination.Metrics = { Status: 'Enabled', EventThreshold: { Minutes: 15 } }; delete x.Destination.ReplicationTime; });
  yield rule0((x) => { x.Destination.Metrics = { Status: 'Enabled' }; delete x.Destination.ReplicationTime; });
  yield rule0((x) => { x.Destination.Metrics = { Status: 'Disabled' }; delete x.Destination.ReplicationTime; });
  yield rule0((x) => { x.Destination.ReplicationTime = { Status: 'Disabled', Time: { Minutes: 15 } }; x.Destination.Metrics = { Status: 'Disabled' }; });
  yield rule0((x) => { x.Destination.ReplicationTime = { Status: 'Enabled', Time: { Minutes: 15 } }; x.Destination.Metrics = { Status: 'Enabled' }; });
  yield rule0((x) => { x.Destination.ReplicationTime = { Status: 'Enabled', Time: { Minutes: 15 } }; x.Destination.Metrics = { Status: 'Disabled' }; });
  // SSE-KMS: 鍵だけ / 選択だけ / 両方 / 鍵がリテラル
  yield rule0((x) => { x.SourceSelectionCriteria = { SseKmsEncryptedObjects: { Status: 'Enabled' } }; delete x.Destination.EncryptionConfiguration; });
  yield rule0((x) => { x.SourceSelectionCriteria = { SseKmsEncryptedObjects: { Status: 'Disabled' } }; delete x.Destination.EncryptionConfiguration; });
  yield rule0((x) => { x.SourceSelectionCriteria = { ReplicaModifications: { Status: 'Enabled' } }; });
  yield rule0((x) => { x.Destination.EncryptionConfiguration = { ReplicaKmsKeyID: 'arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000000' }; delete x.SourceSelectionCriteria; });
  yield rule0((x) => {
    x.SourceSelectionCriteria = { SseKmsEncryptedObjects: { Status: 'Enabled' } };
    x.Destination.EncryptionConfiguration = { ReplicaKmsKeyID: 'arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000000' };
  });
  yield rule0((x) => { x.SourceSelectionCriteria = { SseKmsEncryptedObjects: { Status: 'Enabled' } }; x.Destination.EncryptionConfiguration = { ReplicaKmsKeyID: 'alias/aws/s3' }; });
  yield rule0((x) => { x.Id = 'x'.repeat(256); });
  yield rule0((x) => { x.Id = 'x'.repeat(255); });
}

function* gRole(base: any): Gen {
  const role = (v: unknown): Mutant => ['role', editSource(base, (p) => { p.ReplicationConfiguration.Role = v; })];
  yield role('not-an-arn');
  yield role('arn:aws:iam::111122223333:role/replication');
  yield role('arn:aws:iam::111122223333:user/replication');
}

const GENERIC = [gOmission, gVersioning, gStatus, gNumeric, gStorageClass, gSchema, gFilter, gDuplication, gDestination, gRole];

/** ルール固有: そのルールの fail と pass の差分の両側を、兄弟の形と組み合わせる。 */
function* specific(ruleId: string, pass: any): Gen {
  const R = 'pf-s3-replication-';
  if (ruleId === `${R}priority-duplicate`) {
    for (const [a, b] of [[1, 1], [0, 0], [2, 2], [1, 2], [2, 1], [0, 1]]) {
      yield ['priority-pair', editRules(pass, (x) => { x[0].Priority = a; x[1].Priority = b; })];
      yield ['priority-pair', editRules(pass, (x) => { x[0].Priority = a; x[1].Priority = b; x[1].Status = 'Disabled'; })];
    }
    yield ['priority-pair', editRules(pass, (x) => { x[0].Priority = 1; x[1].Priority = '1'; })];
    yield ['priority-pair', editRules(pass, (x) => { const d = clone(x[0]); d.Priority = 3; d.Filter = { Prefix: 'c/' }; x.push(d); x[1].Priority = 3; })];
  }
  if (ruleId === `${R}rtc-minutes-15`) {
    for (const t of MINUTES) {
      for (const e of MINUTES) {
        if (![14, 15, 16, 30].includes(t) || ![14, 15, 16, 30].includes(e)) continue;
        yield ['rtc-minutes', editRule(pass, 0, (x) => { x.Destination.ReplicationTime.Time.Minutes = t; x.Destination.Metrics.EventThreshold.Minutes = e; })];
      }
    }
  }
  if (ruleId === `${R}tag-filter-delete-marker` || ruleId === `${R}filter-requires-delete-marker`) {
    for (const f of [{ TagFilter: TAG }, { And: { TagFilters: [TAG] } }, { And: { Prefix: 'p/', TagFilters: [TAG] } }, { And: { Prefix: 'p/' } }, { Prefix: 'p/' }]) {
      for (const dmr of [undefined, 'Enabled', 'Disabled']) {
        for (const prio of [undefined, 1]) {
          yield ['filter-dmr', editRule(pass, 0, (x) => {
            x.Filter = clone(f);
            delete x.DeleteMarkerReplication; delete x.Priority;
            if (dmr) x.DeleteMarkerReplication = { Status: dmr };
            if (prio !== undefined) x.Priority = prio;
          })];
        }
      }
    }
  }
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, S3Client>();
function s3(conn: EmulatorConnection): S3Client {
  let c = clients.get(conn);
  if (!c) {
    c = new S3Client({ ...clientConfig(conn), forcePathStyle: true });
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

/** エミュレータのサービスエラー（SDK の例外と同じ形にして serviceError() に通せるようにする）。 */
class RawServiceError extends Error {
  readonly $metadata: { httpStatusCode: number };
  constructor(readonly Code: string, message: string, status: number) {
    super(message);
    this.$metadata = { httpStatusCode: status };
  }
}

const sha256 = (s: string | Buffer) => createHash('sha256').update(s).digest('hex');
const hmac = (k: Buffer | string, s: string) => createHmac('sha256', k).update(s).digest();

/**
 * SigV4 で署名した POST を 1 本。IAM / STS（query）と KMS（JSON 1.1）用。宛先は 127.0.0.1 以外なら送らない。
 * 署名を自前で持つのは、IAM / KMS の SDK クライアントを devDependency に足さないため。
 */
async function signedPost(conn: EmulatorConnection, service: string, body: string, headers: Record<string, string>): Promise<{ status: number; text: string }> {
  const url = new URL(conn.endpoint);
  if (url.hostname !== '127.0.0.1') throw new Error(`emulator-sweep: refusing to send a request to ${url.hostname} (only 127.0.0.1 is allowed)`);
  const amzDate = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const day = amzDate.slice(0, 8);
  const h: Record<string, string> = { ...headers, 'host': url.host, 'x-amz-date': amzDate };
  const names = Object.keys(h).map((k) => k.toLowerCase()).sort();
  const lower = Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));
  const canonical = ['POST', '/', '', ...names.map((k) => `${k}:${lower[k].trim()}`), '', names.join(';'), sha256(body)].join('\n');
  const scope = `${day}/${conn.region}/${service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonical)].join('\n');
  const key = hmac(hmac(hmac(hmac(`AWS4${conn.credentials.secretAccessKey}`, day), conn.region), service), 'aws4_request');
  const signature = createHmac('sha256', key).update(toSign).digest('hex');
  const auth = `AWS4-HMAC-SHA256 Credential=${conn.credentials.accessKeyId}/${scope}, SignedHeaders=${names.join(';')}, Signature=${signature}`;
  return new Promise((resolve, reject) => {
    const req = https.request({
      hostname: url.hostname, port: url.port, path: '/', method: 'POST',
      headers: { ...h, 'authorization': auth, 'content-length': Buffer.byteLength(body) },
      agent: new https.Agent({ ca: conn.ca }), timeout: 30_000,
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.end(body);
  });
}

async function query(conn: EmulatorConnection, service: string, params: Record<string, string>): Promise<string> {
  const body = new URLSearchParams(params).toString();
  const r = await signedPost(conn, service, body, { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' });
  if (r.status >= 300) {
    throw new RawServiceError(/<Code>([^<]*)<\/Code>/.exec(r.text)?.[1] ?? String(r.status), /<Message>([^<]*)<\/Message>/.exec(r.text)?.[1] ?? r.text.slice(0, 200), r.status);
  }
  return r.text;
}

async function kms(conn: EmulatorConnection, action: string, input: unknown): Promise<any> {
  const r = await signedPost(conn, 'kms', JSON.stringify(input), { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': `TrentService.${action}` });
  const out = r.text ? JSON.parse(r.text) : {};
  if (r.status >= 300) throw new RawServiceError(String(out.__type ?? r.status).split('#').pop()!, String(out.message ?? out.Message ?? ''), r.status);
  return out;
}

const accounts = new WeakMap<EmulatorConnection, string>();
async function accountOf(conn: EmulatorConnection): Promise<string> {
  let a = accounts.get(conn);
  if (!a) {
    const xml = await query(conn, 'sts', { Action: 'GetCallerIdentity', Version: '2011-06-15' });
    a = /<Account>(\d+)<\/Account>/.exec(xml)?.[1];
    if (!a) throw new Error(`could not read the emulator account from GetCallerIdentity: ${xml.slice(0, 200)}`);
    accounts.set(conn, a);
  }
  return a;
}

/** トークンを実体に置き換えた複製。 */
export function resolveTokens(v: unknown, map: Record<string, string>): unknown {
  if (typeof v === 'string') return map[v] ?? v;
  if (Array.isArray(v)) return v.map((x) => resolveTokens(x, map));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolveTokens(x, map)]));
  return v;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let plan: ReplicationPlan;
  try {
    plan = mapTemplate(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = s3(conn);
  const tag = randomBytes(6).toString('hex');
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  /** 前提リソースのうち、テンプレートの値そのもの（版管理の Status、信頼ポリシー）を送る段のサービスエラーは拒否として数える。 */
  const rejectAt = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se || se.status >= 500) return fail(stage, e);
    return { outcome: 'rejected', stage, errorCode: se.code, errorMessage: `${stage}: ${se.message}` };
  };
  const map: Record<string, string> = {};
  const buckets: string[] = [];
  const roles: string[] = [];
  const keys: string[] = [];
  try {
    try {
      map[TOKEN.account] = await accountOf(conn);
    } catch (e) {
      return fail('sts', e);
    }
    const inPolicy = (doc: unknown) => JSON.stringify(doc).split(ACCOUNT_IN_POLICY).join(map[TOKEN.account]);
    for (const [id, r] of Object.entries(plan.roles)) {
      const name = `pfe-${tag}-${id}`.slice(0, 64);
      try {
        const xml = await query(conn, 'iam', {
          Action: 'CreateRole', Version: '2010-05-08', RoleName: name, AssumeRolePolicyDocument: inPolicy(r.assumeRolePolicyDocument),
        });
        roles.push(name);
        const arn = /<Arn>([^<]+)<\/Arn>/.exec(xml)?.[1];
        if (!arn) return fail('create_role', new Error(`no Arn in CreateRole response: ${xml.slice(0, 200)}`));
        map[TOKEN.role(id)] = arn;
      } catch (e) {
        return rejectAt('create_role', e);
      }
    }
    for (const [id, k] of Object.entries(plan.keys)) {
      try {
        const out = await kms(conn, 'CreateKey', k.keyPolicy !== undefined ? { Policy: inPolicy(k.keyPolicy) } : {});
        keys.push(out.KeyMetadata.KeyId);
        map[TOKEN.key(id)] = out.KeyMetadata.Arn;
      } catch (e) {
        return rejectAt('create_key', e);
      }
    }
    // 宛先を先に作る（元の PutBucketReplication が宛先の存在と版管理を見る）
    const bucketPlan: [token: string, name: string, versioning: string | undefined][] = [
      ...Object.entries(plan.buckets).map(([id, b], i): [string, string, string | undefined] => [TOKEN.bucket(id), `pfe-${tag}-d${i}`, b.versioning]),
      [TOKEN.source, `pfe-${tag}-src`, plan.sourceVersioning],
    ];
    let sourceName = '';
    for (const [token, name, versioning] of bucketPlan) {
      try {
        await client.send(new CreateBucketCommand({ Bucket: name }));
        buckets.push(name);
      } catch (e) {
        return fail('create_bucket', e);
      }
      map[token] = `arn:aws:s3:::${name}`;
      if (token === TOKEN.source) sourceName = name;
      if (versioning !== undefined) {
        try {
          await client.send(new PutBucketVersioningCommand({ Bucket: name, VersioningConfiguration: { Status: versioning as any } }));
        } catch (e) {
          return rejectAt(token === TOKEN.source ? 'put_versioning(source)' : 'put_versioning(destination)', e);
        }
      }
    }
    const input = resolveTokens(plan.replication, map) as any;
    try {
      await client.send(new PutBucketReplicationCommand({ Bucket: sourceName, ReplicationConfiguration: input }));
    } catch (e) {
      const se = serviceError(e);
      if (!se) return fail('put', e);
      if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
    }
    let got: any;
    try {
      got = await client.send(new GetBucketReplicationCommand({ Bucket: sourceName }));
    } catch (e) {
      return fail('get', e);
    }
    return { outcome: 'accepted', roundTripMismatches: subsetMismatches(canonicalJson(input), canonicalJson(got.ReplicationConfiguration ?? {})) };
  } finally {
    // 元バケットを先に消す（宛先は元から参照されている）
    for (const b of buckets.reverse()) await client.send(new DeleteBucketCommand({ Bucket: b })).catch(() => undefined);
    for (const r of roles) await query(conn, 'iam', { Action: 'DeleteRole', Version: '2010-05-08', RoleName: r }).catch(() => undefined);
    for (const k of keys) await kms(conn, 'ScheduleKeyDeletion', { KeyId: k, PendingWindowInDays: 7 }).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- family

const R = 'pf-s3-replication-';

export const s3Replication: ApiFamily = {
  name: 's3-replication',
  resourceTypes: ['AWS::S3::Bucket', 'AWS::IAM::Role', 'AWS::KMS::Key'],
  selectRules: (ids) => ids.filter((id) => /^pf-s3-.*replication/.test(id)).sort(),
  notApplicable: {
    // PutBucketReplication は Role の ARN の形しか見ない（本物の S3 も、信頼ポリシーが lambda だけのロールで CREATE_COMPLETE）。
    // 失敗はオブジェクトを置いた後の複製（AssumeRoleNotPermitted）でしか起きず、fail テンプレートは SQS 通知と
    // カスタムリソースのプローブを要する。API 1 回の受理/拒否では測れない。
    [`${R}role-trust`]: 'the constraint only shows at replication time (AssumeRoleNotPermitted after PutObject, behind a '
      + 'Custom::CdkpfProbe); PutBucketReplication never reads the role trust policy, so a single API call cannot judge it',
  },
  translationLoss: {},
  knownGaps: [{
    id: 's3-replication-filter-prefix-and-tag',
    why: 'Filter with both Prefix and TagFilter, not wrapped in And. The S3 API rejects it (MalformedXML: the XML Filter is a '
      + 'choice), but the CloudFormation handler does not forward both members, so the template deploys.',
    evidence: 'real S3 API PutBucketReplication MalformedXML 2026-12-09 us-east-1; CloudFormation CREATE_COMPLETE 2026-12-09 us-east-1',
    matches(apiInput, emu) {
      if (emu.outcome !== 'rejected' || emu.errorCode !== 'MalformedXML') return false;
      return ((apiInput as any)?.Rules ?? []).some((r: any) => r?.Filter?.Prefix !== undefined && r?.Filter?.Tag !== undefined);
    },
  }] as KnownGap[],
  toApiInput: (template) => mapTemplate(template),
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const g of GENERIC) yield* g(pass);
    yield* specific(ruleId, pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const rules = rulesOf(template);
    if (rules.length > 1) {
      for (let i = 0; i < rules.length; i++) yield [`remove rule[${i}]`, editRules(template, (x) => { x.splice(i, 1); })];
    }
    for (const [ri, r] of rules.entries()) {
      for (const f of RULE_OMITTABLE) if (f in r) yield [`remove rule[${ri}].${f}`, editRule(template, ri, (x) => { delete x[f]; })];
      for (const f of DEST_OMITTABLE) {
        if (f in (r.Destination ?? {})) yield [`remove rule[${ri}].Destination.${f}`, editRule(template, ri, (x) => { delete x.Destination[f]; })];
      }
    }
    if ('VersioningConfiguration' in template.Resources[sourceIdOf(template)].Properties) {
      yield ['remove source VersioningConfiguration', editSource(template, (p) => { delete p.VersioningConfiguration; })];
    }
  },
  focus: (template) => {
    const t = clone(template.Resources ?? {});
    // 差分に要らない信頼ポリシーとキーポリシーは畳む
    for (const r of Object.values<any>(t)) {
      if (r?.Properties?.AssumeRolePolicyDocument) r.Properties.AssumeRolePolicyDocument = '<trust policy>';
      if (r?.Properties?.KeyPolicy) r.Properties.KeyPolicy = '<key policy>';
    }
    return t;
  },
};
