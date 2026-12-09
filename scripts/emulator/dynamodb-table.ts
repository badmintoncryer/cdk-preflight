/**
 * emulator-sweep の DynamoDB テーブル ファミリー（AWS::DynamoDB::Table -> CreateTable + 後続の Update*）。
 *
 * CloudFormation のスタックはデプロイしない。テーブルのプロパティを「CreateTable の入力 + 作成後に呼ぶ API」という
 * 計画（TablePlan）に写し、その順にエミュレータで叩いて、Describe* で往復を確かめ、最後にテーブルを消す:
 *   - TableName / AttributeDefinitions / KeySchema / BillingMode / ProvisionedThroughput / OnDemandThroughput /
 *     WarmThroughput / GlobalSecondaryIndexes / LocalSecondaryIndexes / VectorIndexes / TableClass /
 *     DeletionProtectionEnabled / Tags                       -> CreateTable の同名項目
 *   - SSESpecification{SSEEnabled, SSEType, KMSMasterKeyId}  -> CreateTable の SSESpecification{Enabled, SSEType, KMSMasterKeyId}
 *   - StreamSpecification{StreamViewType}                     -> CreateTable の StreamSpecification{StreamEnabled: true, StreamViewType}
 *   - ResourcePolicy{PolicyDocument}                          -> CreateTable の ResourcePolicy（詰めた JSON 文字列）
 *   - TimeToLiveSpecification（Enabled: true のときだけ）      -> UpdateTimeToLive
 *   - PointInTimeRecoverySpecification                        -> UpdateContinuousBackups
 *   - ContributorInsightsSpecification（表と GSI、Enabled: true のときだけ） -> UpdateContributorInsights（ENABLE + Mode）
 * TTL と Contributor Insights を Enabled: false で呼ばないのは、CloudFormation が作成時に無効のものを有効化しないから
 * （API に「無効化」を送ると、もともと無効の表で弾かれうる。送っていない操作の拒否を拾わない）。
 *
 * TableName が無ければ call が乱数の名前を付ける（API 入力の比較・重複排除では名前を持たない）。
 * 組み込み関数は ResourcePolicy の中の Fn::Sub / Ref の擬似パラメータ（AWS::AccountId / AWS::Region / AWS::Partition）
 * だけを解決する。アカウントはエミュレータのもの（トークンにして call が置き換える）。それ以外の組み込み関数、未知の
 * プロパティ、テーブル以外のリソースは MapperError（黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。
 * KinesisStreamSpecification（EnableKinesisStreamingDestination、ストリームが要る）と ImportSourceSpecification
 * （ImportTable、S3 のデータが要る）は CreateTable では送れないので MapperError で、それを読むルールは notApplicable。
 *
 * 真偽値・整数は CloudFormation と同じく "true" / "10" のような文字列も受ける。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-dynamodb は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateTableCommand,
  DeleteTableCommand,
  DescribeContinuousBackupsCommand,
  DescribeContributorInsightsCommand,
  DescribeTableCommand,
  DescribeTimeToLiveCommand,
  DynamoDBClient,
  GetResourcePolicyCommand,
  ListTagsOfResourceCommand,
  UpdateContinuousBackupsCommand,
  UpdateContributorInsightsCommand,
  UpdateTableCommand,
  UpdateTimeToLiveCommand,
} from '@aws-sdk/client-dynamodb';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- plan

export interface ContributorInsightsCall {
  readonly IndexName?: string;
  readonly ContributorInsightsAction: 'ENABLE';
  readonly ContributorInsightsMode?: string;
}

/** テンプレートから作る API 呼び出しの列。TableName はテンプレートが書いたときだけ create に入る。 */
export interface TablePlan {
  readonly create: Record<string, any>;
  readonly ttl?: { Enabled: boolean; AttributeName?: string };
  readonly pitr?: { PointInTimeRecoveryEnabled: boolean; RecoveryPeriodInDays?: number };
  readonly contributorInsights?: ContributorInsightsCall[];
}

/** エミュレータのアカウント ID に置き換えるトークン。 */
export const ACCOUNT_TOKEN = '${cdkpf:account}';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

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

function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean literal: ${JSON.stringify(v)}`);
}

/** 書かれている項目だけを写す（無い項目を足さない）。 */
function pick(o: Record<string, any>, fields: Record<string, (v: unknown, where: string) => unknown>, where: string): Record<string, unknown> {
  only(o, Object.keys(fields), where);
  const out: Record<string, unknown> = {};
  for (const [k, f] of Object.entries(fields)) if (o[k] !== undefined) out[k] = f(o[k], `${where}.${k}`);
  return out;
}

const keySchema = (v: unknown, where: string) => list(v, where).map((e, i) =>
  pick(obj(e, `${where}[${i}]`), { AttributeName: str, KeyType: str }, `${where}[${i}]`));
const projection = (v: unknown, where: string) => pick(obj(v, where), {
  ProjectionType: str,
  NonKeyAttributes: (x, w) => list(x, w).map((a, i) => str(a, `${w}[${i}]`)),
}, where);
const provisioned = (v: unknown, where: string) => pick(obj(v, where), { ReadCapacityUnits: int, WriteCapacityUnits: int }, where);
const onDemand = (v: unknown, where: string) => pick(obj(v, where), { MaxReadRequestUnits: int, MaxWriteRequestUnits: int }, where);
const warm = (v: unknown, where: string) => pick(obj(v, where), { ReadUnitsPerSecond: int, WriteUnitsPerSecond: int }, where);

/** ResourcePolicy の中の擬似パラメータ。アカウントはトークン（call がエミュレータのアカウントに置き換える）。 */
const PSEUDO: Record<string, string> = { 'AWS::AccountId': ACCOUNT_TOKEN, 'AWS::Region': 'us-east-1', 'AWS::Partition': 'aws' };

/** ポリシー文書の中の Fn::Sub / Ref を擬似パラメータだけ解決する。 */
export function resolvePolicy(v: unknown, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolvePolicy(x, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    const p = PSEUDO[String(v.Ref)];
    if (p === undefined) throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
    return p;
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}]*)\}/g, (_m: string, name: string) => {
      const p = PSEUDO[name];
      if (p === undefined) throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
      return p;
    });
  }
  if (keys.some((k) => k.startsWith('Fn::'))) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolvePolicy(v[k], `${where}.${k}`);
  return out;
}

const TABLE_FIELDS = [
  'AttributeDefinitions', 'BillingMode', 'ContributorInsightsSpecification', 'DeletionProtectionEnabled', 'GlobalSecondaryIndexes',
  'KeySchema', 'LocalSecondaryIndexes', 'OnDemandThroughput', 'PointInTimeRecoverySpecification', 'ProvisionedThroughput',
  'ResourcePolicy', 'SSESpecification', 'StreamSpecification', 'TableClass', 'TableName', 'Tags', 'TimeToLiveSpecification',
  'VectorIndexes', 'WarmThroughput',
] as const;

function contributorInsights(v: unknown, where: string, indexName?: string): ContributorInsightsCall | undefined {
  const c = pick(obj(v, where), { Enabled: bool, Mode: str }, where);
  if (c.Enabled === undefined) throw new MapperError(`${where}.Enabled: required`);
  if (!c.Enabled) return undefined;
  return {
    ...(indexName === undefined ? {} : { IndexName: indexName }),
    ContributorInsightsAction: 'ENABLE',
    ...(c.Mode === undefined ? {} : { ContributorInsightsMode: c.Mode as string }),
  };
}

/** AWS::DynamoDB::Table の Properties -> 計画。 */
export function mapTable(props: unknown): TablePlan {
  const p = obj(props, 'Properties');
  only(p, TABLE_FIELDS, 'Properties');
  const create: Record<string, any> = {};
  const insights: ContributorInsightsCall[] = [];
  if (p.TableName !== undefined) create.TableName = str(p.TableName, 'TableName');
  if (p.AttributeDefinitions !== undefined) {
    create.AttributeDefinitions = list(p.AttributeDefinitions, 'AttributeDefinitions').map((a, i) =>
      pick(obj(a, `AttributeDefinitions[${i}]`), { AttributeName: str, AttributeType: str }, `AttributeDefinitions[${i}]`));
  }
  if (p.KeySchema !== undefined) create.KeySchema = keySchema(p.KeySchema, 'KeySchema');
  if (p.BillingMode !== undefined) create.BillingMode = str(p.BillingMode, 'BillingMode');
  if (p.ProvisionedThroughput !== undefined) create.ProvisionedThroughput = provisioned(p.ProvisionedThroughput, 'ProvisionedThroughput');
  if (p.OnDemandThroughput !== undefined) create.OnDemandThroughput = onDemand(p.OnDemandThroughput, 'OnDemandThroughput');
  if (p.WarmThroughput !== undefined) create.WarmThroughput = warm(p.WarmThroughput, 'WarmThroughput');
  if (p.GlobalSecondaryIndexes !== undefined) {
    create.GlobalSecondaryIndexes = list(p.GlobalSecondaryIndexes, 'GlobalSecondaryIndexes').map((g, i) => {
      const w = `GlobalSecondaryIndexes[${i}]`;
      const o = obj(g, w);
      const { ContributorInsightsSpecification: cis, ...rest } = o;
      const out = pick(rest, {
        IndexName: str, KeySchema: keySchema, Projection: projection,
        ProvisionedThroughput: provisioned, OnDemandThroughput: onDemand, WarmThroughput: warm,
      }, w);
      if (cis !== undefined) {
        const c = contributorInsights(cis, `${w}.ContributorInsightsSpecification`, str(o.IndexName, `${w}.IndexName`));
        if (c) insights.push(c);
      }
      return out;
    });
  }
  if (p.LocalSecondaryIndexes !== undefined) {
    create.LocalSecondaryIndexes = list(p.LocalSecondaryIndexes, 'LocalSecondaryIndexes').map((l, i) =>
      pick(obj(l, `LocalSecondaryIndexes[${i}]`), { IndexName: str, KeySchema: keySchema, Projection: projection }, `LocalSecondaryIndexes[${i}]`));
  }
  if (p.VectorIndexes !== undefined) {
    create.VectorIndexes = list(p.VectorIndexes, 'VectorIndexes').map((v, i) => pick(obj(v, `VectorIndexes[${i}]`), {
      IndexName: str,
      VectorAttribute: (x, w) => pick(obj(x, w), { AttributeName: str }, w),
      Projection: projection,
      Dimensions: int,
      DistanceFunction: str,
      SearchSchema: (x, w) => list(x, w).map((e, j) => pick(obj(e, `${w}[${j}]`), { AttributeName: str, SearchSchemaElementType: str }, `${w}[${j}]`)),
    }, `VectorIndexes[${i}]`));
  }
  if (p.SSESpecification !== undefined) {
    const s = pick(obj(p.SSESpecification, 'SSESpecification'), { SSEEnabled: bool, SSEType: str, KMSMasterKeyId: str }, 'SSESpecification');
    const out: Record<string, unknown> = {};
    if (s.SSEEnabled !== undefined) out.Enabled = s.SSEEnabled;
    if (s.SSEType !== undefined) out.SSEType = s.SSEType;
    if (s.KMSMasterKeyId !== undefined) out.KMSMasterKeyId = s.KMSMasterKeyId;
    create.SSESpecification = out;
  }
  if (p.StreamSpecification !== undefined) {
    const s = pick(obj(p.StreamSpecification, 'StreamSpecification'), { StreamViewType: str }, 'StreamSpecification');
    create.StreamSpecification = { StreamEnabled: true, ...s };
  }
  if (p.ResourcePolicy !== undefined) {
    const r = obj(p.ResourcePolicy, 'ResourcePolicy');
    only(r, ['PolicyDocument'], 'ResourcePolicy');
    // CloudFormation と同じく詰めた JSON（pf-dynamodb-resource-policy-size の 20480 バイトはこの形で測った）
    create.ResourcePolicy = JSON.stringify(resolvePolicy(obj(r.PolicyDocument, 'ResourcePolicy.PolicyDocument'), 'ResourcePolicy.PolicyDocument'));
  }
  if (p.TableClass !== undefined) create.TableClass = str(p.TableClass, 'TableClass');
  if (p.DeletionProtectionEnabled !== undefined) create.DeletionProtectionEnabled = bool(p.DeletionProtectionEnabled, 'DeletionProtectionEnabled');
  if (p.Tags !== undefined) {
    create.Tags = list(p.Tags, 'Tags').map((t, i) => pick(obj(t, `Tags[${i}]`), { Key: str, Value: str }, `Tags[${i}]`));
  }
  let ttl: TablePlan['ttl'];
  if (p.TimeToLiveSpecification !== undefined) {
    const t = pick(obj(p.TimeToLiveSpecification, 'TimeToLiveSpecification'), { Enabled: bool, AttributeName: str }, 'TimeToLiveSpecification');
    if (t.Enabled === undefined) throw new MapperError('TimeToLiveSpecification.Enabled: required');
    if (t.Enabled) ttl = t as TablePlan['ttl'];
  }
  let pitr: TablePlan['pitr'];
  if (p.PointInTimeRecoverySpecification !== undefined) {
    const w = 'PointInTimeRecoverySpecification';
    const s = pick(obj(p.PointInTimeRecoverySpecification, w), { PointInTimeRecoveryEnabled: bool, RecoveryPeriodInDays: int }, w);
    // CloudFormation は PointInTimeRecoveryEnabled を省くと false として送る
    pitr = { PointInTimeRecoveryEnabled: (s.PointInTimeRecoveryEnabled as boolean | undefined) ?? false,
      ...(s.RecoveryPeriodInDays === undefined ? {} : { RecoveryPeriodInDays: s.RecoveryPeriodInDays as number }) };
  }
  if (p.ContributorInsightsSpecification !== undefined) {
    const c = contributorInsights(p.ContributorInsightsSpecification, 'ContributorInsightsSpecification');
    if (c) insights.unshift(c);
  }
  return {
    create,
    ...(ttl ? { ttl } : {}),
    ...(pitr ? { pitr } : {}),
    ...(insights.length ? { contributorInsights: insights } : {}),
  };
}

// ---------------------------------------------------------------- template helpers

/** テンプレートの唯一の AWS::DynamoDB::Table（それ以外のリソースは MapperError）。 */
export function tableOf(template: any): { name: string; props: any } {
  const entries = Object.entries<any>(template?.Resources ?? {});
  const others = entries.filter(([, r]) => r?.Type !== 'AWS::DynamoDB::Table');
  if (others.length) throw new MapperError(`resources other than AWS::DynamoDB::Table: ${others.map(([n, r]) => `${n} (${r?.Type})`).join(', ')}`);
  if (entries.length !== 1) throw new MapperError(`expected exactly one AWS::DynamoDB::Table, found ${entries.length}`);
  const [name, res] = entries[0];
  return { name, props: res.Properties ?? {} };
}

export function withProps(template: any, props: any): any {
  const t = clone(template);
  const { name } = tableOf(t);
  t.Resources[name].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- round trip

const byName = <T extends Record<string, any>>(xs: T[] | undefined, key: string): T[] | undefined =>
  xs === undefined ? undefined : [...xs].sort((a, b) => String(a[key]).localeCompare(String(b[key])));

/** 比較用に、送った計画を Describe 側の形に寄せる（送る入力は変えない）。 */
export function expectedView(plan: TablePlan, tableName: string, account: string): Record<string, any> {
  const c = clone(plan.create);
  c.TableName = tableName;
  c.AttributeDefinitions = byName(c.AttributeDefinitions, 'AttributeName');
  c.GlobalSecondaryIndexes = byName(c.GlobalSecondaryIndexes, 'IndexName');
  c.LocalSecondaryIndexes = byName(c.LocalSecondaryIndexes, 'IndexName');
  c.VectorIndexes = byName(c.VectorIndexes, 'IndexName');
  // ListTagsOfResource は送った順を保たない（エミュレータで実測: k10 が k2 より先）
  c.Tags = byName(c.Tags, 'Key');
  // KMSMasterKeyId は別名で送っても Describe は鍵の ARN で返すので比べない
  if (isObj(c.SSESpecification)) delete c.SSESpecification.KMSMasterKeyId;
  if (typeof c.ResourcePolicy === 'string') c.ResourcePolicy = JSON.parse(c.ResourcePolicy.split(ACCOUNT_TOKEN).join(account));
  if (isObj(c.SSESpecification) && c.SSESpecification.Enabled === false) delete c.SSESpecification.SSEType;
  return {
    create: c,
    ...(plan.ttl ? { ttl: plan.ttl } : {}),
    ...(plan.pitr ? { pitr: plan.pitr } : {}),
    ...(plan.contributorInsights ? { contributorInsights: plan.contributorInsights } : {}),
  };
}

const throughputView = (t: any) => (t ? { ReadCapacityUnits: t.ReadCapacityUnits, WriteCapacityUnits: t.WriteCapacityUnits } : undefined);

/** DescribeTable の TableDescription を CreateTable の入力の形に。 */
export function describeView(d: any): Record<string, any> {
  const gsi = (d.GlobalSecondaryIndexes as any[] | undefined)?.map((g) => ({
    IndexName: g.IndexName, KeySchema: g.KeySchema, Projection: g.Projection,
    ProvisionedThroughput: throughputView(g.ProvisionedThroughput), OnDemandThroughput: g.OnDemandThroughput, WarmThroughput: g.WarmThroughput,
  }));
  const lsi = (d.LocalSecondaryIndexes as any[] | undefined)?.map((l) => ({ IndexName: l.IndexName, KeySchema: l.KeySchema, Projection: l.Projection }));
  const sse = d.SSEDescription;
  return {
    TableName: d.TableName,
    AttributeDefinitions: byName(d.AttributeDefinitions, 'AttributeName'),
    KeySchema: d.KeySchema,
    BillingMode: d.BillingModeSummary?.BillingMode ?? 'PROVISIONED',
    ProvisionedThroughput: throughputView(d.ProvisionedThroughput),
    OnDemandThroughput: d.OnDemandThroughput,
    WarmThroughput: d.WarmThroughput,
    GlobalSecondaryIndexes: byName(gsi, 'IndexName'),
    LocalSecondaryIndexes: byName(lsi, 'IndexName'),
    VectorIndexes: byName(d.VectorIndexes, 'IndexName'),
    SSESpecification: sse
      ? { Enabled: ['ENABLED', 'ENABLING', 'UPDATING'].includes(sse.Status), SSEType: sse.SSEType }
      : { Enabled: false },
    StreamSpecification: d.StreamSpecification,
    TableClass: d.TableClassSummary?.TableClass ?? 'STANDARD',
    DeletionProtectionEnabled: d.DeletionProtectionEnabled ?? false,
  };
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Gen = Iterable<readonly [string, P]>;

const set = (base: P, f: (p: P) => void): P => { const p = clone(base); f(p); return p; };
const attrs = (n: number, prefix = 'a') => Array.from({ length: n }, (_, i) => `${prefix}${i}`);
const gsis = (p: P): any[] => (Array.isArray(p.GlobalSecondaryIndexes) ? p.GlobalSecondaryIndexes : []);
const hashName = (p: P): string => (Array.isArray(p.KeySchema) ? p.KeySchema.find((k: any) => k?.KeyType === 'HASH')?.AttributeName : undefined) ?? 'pk';
/** 属性定義に名前が無ければ S で足す（変異の焦点を外さないため）。 */
const withAttr = (p: P, name: string, type = 'S'): void => {
  p.AttributeDefinitions ??= [];
  if (!p.AttributeDefinitions.some((a: any) => a?.AttributeName === name)) p.AttributeDefinitions.push({ AttributeName: name, AttributeType: type });
};
const onDemandMode = (p: P): void => { p.BillingMode = 'PAY_PER_REQUEST'; delete p.ProvisionedThroughput; for (const g of gsis(p)) delete g.ProvisionedThroughput; };
const provisionedMode = (p: P): void => {
  p.BillingMode = 'PROVISIONED';
  p.ProvisionedThroughput = { ReadCapacityUnits: 1, WriteCapacityUnits: 1 };
  for (const g of gsis(p)) g.ProvisionedThroughput = { ReadCapacityUnits: 1, WriteCapacityUnits: 1 };
};
const gsi = (name: string, hash: string, projectionType = 'KEYS_ONLY', nonKey?: string[]) => ({
  IndexName: name,
  KeySchema: [{ AttributeName: hash, KeyType: 'HASH' }],
  Projection: { ProjectionType: projectionType, ...(nonKey ? { NonKeyAttributes: nonKey } : {}) },
});
const lsi = (name: string, hash: string, range: string, projectionType = 'KEYS_ONLY', nonKey?: string[]) => ({
  IndexName: name,
  KeySchema: [{ AttributeName: hash, KeyType: 'HASH' }, { AttributeName: range, KeyType: 'RANGE' }],
  Projection: { ProjectionType: projectionType, ...(nonKey ? { NonKeyAttributes: nonKey } : {}) },
});
/** HASH + RANGE の表に（LSI は RANGE 付きの表にしか付かない）。 */
const withRange = (p: P): void => {
  const h = hashName(p);
  if (!p.KeySchema?.some((k: any) => k?.KeyType === 'RANGE')) p.KeySchema = [{ AttributeName: h, KeyType: 'HASH' }, { AttributeName: 'sk', KeyType: 'RANGE' }];
  withAttr(p, h);
  withAttr(p, 'sk');
};

function* gOmission(base: P): Gen {
  for (const k of Object.keys(base)) yield ['omission', set(base, (p) => delete p[k])];
  for (const k of Object.keys(base)) {
    if (!isObj(base[k])) continue;
    for (const f of Object.keys(base[k])) yield ['omission', set(base, (p) => delete p[k][f])];
  }
  for (const key of ['GlobalSecondaryIndexes', 'LocalSecondaryIndexes', 'VectorIndexes']) {
    for (const [i, ix] of (Array.isArray(base[key]) ? base[key] : []).entries()) {
      if (!isObj(ix)) continue;
      for (const f of Object.keys(ix)) yield ['omission', set(base, (p) => delete p[key][i][f])];
      if (isObj(ix.Projection) && 'NonKeyAttributes' in ix.Projection) yield ['omission', set(base, (p) => delete p[key][i].Projection.NonKeyAttributes)];
    }
  }
}

function* gBilling(base: P): Gen {
  for (const mode of [undefined, 'PAY_PER_REQUEST', 'PROVISIONED', 'pay_per_request', '']) {
    for (const tp of [undefined, { ReadCapacityUnits: 1, WriteCapacityUnits: 1 }]) {
      yield ['billing', set(base, (p) => {
        if (mode === undefined) delete p.BillingMode; else p.BillingMode = mode;
        if (tp === undefined) delete p.ProvisionedThroughput; else p.ProvisionedThroughput = clone(tp);
      })];
    }
  }
  for (const [r, w] of [[0, 1], [1, 0], [-1, 1], [1, 40000], [40000, 40000], [40001, 1], [1, 80001]]) {
    yield ['throughput-value', set(base, (p) => { provisionedMode(p); p.ProvisionedThroughput = { ReadCapacityUnits: r, WriteCapacityUnits: w }; })];
  }
  yield ['throughput-value', set(base, (p) => { provisionedMode(p); p.ProvisionedThroughput = { ReadCapacityUnits: 1 }; })];
  if (gsis(base).length) {
    yield ['gsi-billing', set(base, (p) => { onDemandMode(p); p.GlobalSecondaryIndexes[0].ProvisionedThroughput = { ReadCapacityUnits: 1, WriteCapacityUnits: 1 }; })];
    yield ['gsi-billing', set(base, (p) => { provisionedMode(p); delete p.GlobalSecondaryIndexes[0].ProvisionedThroughput; })];
    yield ['gsi-billing', set(base, (p) => { provisionedMode(p); p.GlobalSecondaryIndexes[0].ProvisionedThroughput = { ReadCapacityUnits: 0, WriteCapacityUnits: 1 }; })];
  }
}

function* gOnDemandThroughput(base: P): Gen {
  for (const mode of ['PAY_PER_REQUEST', 'PROVISIONED']) {
    for (const od of [{ MaxReadRequestUnits: -1 }, { MaxReadRequestUnits: 0 }, { MaxReadRequestUnits: 1 }, { MaxReadRequestUnits: 10 },
      { MaxWriteRequestUnits: 10 }, { MaxReadRequestUnits: 10, MaxWriteRequestUnits: 10 }, {}]) {
      yield ['on-demand-throughput', set(base, (p) => { if (mode === 'PROVISIONED') provisionedMode(p); else onDemandMode(p); p.OnDemandThroughput = clone(od); })];
      if (gsis(base).length) {
        yield ['gsi-on-demand-throughput', set(base, (p) => {
          if (mode === 'PROVISIONED') provisionedMode(p); else onDemandMode(p);
          p.GlobalSecondaryIndexes[0].OnDemandThroughput = clone(od);
        })];
      }
    }
  }
}

function* gWarm(base: P): Gen {
  for (const [r, w] of [[11999, 4000], [12000, 3999], [12000, 4000], [12001, 4001], [0, 0], [40000, 40000], [-1, 4000]]) {
    yield ['warm-throughput', set(base, (p) => { p.WarmThroughput = { ReadUnitsPerSecond: r, WriteUnitsPerSecond: w }; })];
  }
  yield ['warm-throughput', set(base, (p) => { p.WarmThroughput = { ReadUnitsPerSecond: 12000 }; })];
  yield ['warm-throughput', set(base, (p) => { p.WarmThroughput = { WriteUnitsPerSecond: 4000 }; })];
  yield ['warm-throughput', set(base, (p) => { p.WarmThroughput = {}; })];
  yield ['warm-throughput', set(base, (p) => { provisionedMode(p); p.WarmThroughput = { ReadUnitsPerSecond: 12000, WriteUnitsPerSecond: 4000 }; })];
}

function* gKeySchema(base: P): Gen {
  const h = hashName(base);
  const shapes: any[][] = [
    [],
    [{ AttributeName: h, KeyType: 'RANGE' }],
    [{ AttributeName: h, KeyType: 'HASH' }, { AttributeName: 'sk', KeyType: 'HASH' }],
    [{ AttributeName: 'sk', KeyType: 'RANGE' }, { AttributeName: h, KeyType: 'HASH' }],
    [{ AttributeName: h, KeyType: 'HASH' }, { AttributeName: 'sk', KeyType: 'RANGE' }, { AttributeName: 'x', KeyType: 'RANGE' }],
    [{ AttributeName: h, KeyType: 'HASH' }, { AttributeName: h, KeyType: 'RANGE' }],
    [{ AttributeName: h, KeyType: 'hash' }],
  ];
  for (const ks of shapes) {
    yield ['key-schema', set(base, (p) => { p.KeySchema = clone(ks); for (const k of ks) withAttr(p, k.AttributeName); })];
  }
}

function* gAttributes(base: P): Gen {
  const defs: any[] = Array.isArray(base.AttributeDefinitions) ? base.AttributeDefinitions : [];
  for (const [i] of defs.entries()) {
    for (const t of ['S', 'N', 'B', 'BOOL', 's', 'M', '']) yield ['attribute-type', set(base, (p) => { p.AttributeDefinitions[i].AttributeType = t; })];
  }
  yield ['attribute-unused', set(base, (p) => withAttr(p, 'unused'))];
  if (defs.length) {
    yield ['attribute-duplicate', set(base, (p) => p.AttributeDefinitions.push(clone(defs[0])))];
    yield ['attribute-duplicate', set(base, (p) => p.AttributeDefinitions.push({ ...clone(defs[0]), AttributeType: defs[0].AttributeType === 'N' ? 'S' : 'N' }))];
    for (const [i] of defs.entries()) yield ['attribute-missing', set(base, (p) => p.AttributeDefinitions.splice(i, 1))];
  }
  yield ['attribute-missing', set(base, (p) => { p.AttributeDefinitions = []; })];
}

function* gTableName(base: P): Gen {
  for (const n of ['ab', 'abc', 'a'.repeat(255), 'a'.repeat(256), 'a b', 'a.b-c_1', 'a/b', 'tabé', 'ABC', '...', '']) {
    yield ['table-name', set(base, (p) => { p.TableName = n; })];
  }
}

function* gTableClass(base: P): Gen {
  for (const c of ['STANDARD', 'STANDARD_INFREQUENT_ACCESS', 'standard', 'GLACIER', '']) yield ['table-class', set(base, (p) => { p.TableClass = c; })];
}

function* gSse(base: P): Gen {
  for (const enabled of [undefined, true, false, 'true']) {
    for (const type of [undefined, 'KMS', 'AES256', 'kms', '']) {
      for (const key of [undefined, 'alias/aws/dynamodb']) {
        if (enabled === undefined && type === undefined && key === undefined) continue;
        yield ['sse', set(base, (p) => {
          p.SSESpecification = {};
          if (enabled !== undefined) p.SSESpecification.SSEEnabled = enabled;
          if (type !== undefined) p.SSESpecification.SSEType = type;
          if (key !== undefined) p.SSESpecification.KMSMasterKeyId = key;
        })];
      }
    }
  }
}

function* gTtl(base: P): Gen {
  for (const t of [{ Enabled: true }, { Enabled: true, AttributeName: 'ttl' }, { Enabled: true, AttributeName: '' },
    { Enabled: true, AttributeName: 'a'.repeat(255) }, { Enabled: true, AttributeName: 'a'.repeat(256) },
    { Enabled: true, AttributeName: hashName(base) }, { Enabled: 'true', AttributeName: 'ttl' }]) {
    yield ['ttl', set(base, (p) => { p.TimeToLiveSpecification = clone(t); })];
  }
}

function* gPitr(base: P): Gen {
  for (const enabled of [true, false, undefined]) {
    for (const days of [undefined, 0, 1, 10, 35, 36, -1]) {
      yield ['pitr', set(base, (p) => {
        p.PointInTimeRecoverySpecification = {};
        if (enabled !== undefined) p.PointInTimeRecoverySpecification.PointInTimeRecoveryEnabled = enabled;
        if (days !== undefined) p.PointInTimeRecoverySpecification.RecoveryPeriodInDays = days;
      })];
    }
  }
}

function* gInsights(base: P): Gen {
  for (const mode of [undefined, 'ACCESSED_AND_THROTTLED_KEYS', 'THROTTLED_KEYS', 'ALL_KEYS', 'throttled_keys', '']) {
    yield ['contributor-insights', set(base, (p) => { p.ContributorInsightsSpecification = { Enabled: true, ...(mode === undefined ? {} : { Mode: mode }) }; })];
    if (gsis(base).length) {
      yield ['gsi-contributor-insights', set(base, (p) => {
        p.GlobalSecondaryIndexes[0].ContributorInsightsSpecification = { Enabled: true, ...(mode === undefined ? {} : { Mode: mode }) };
      })];
    }
  }
}

function* gStream(base: P): Gen {
  for (const v of ['NEW_IMAGE', 'OLD_IMAGE', 'NEW_AND_OLD_IMAGES', 'KEYS_ONLY', 'new_image', '']) {
    yield ['stream', set(base, (p) => { p.StreamSpecification = { StreamViewType: v }; })];
  }
  yield ['stream', set(base, (p) => { p.StreamSpecification = {}; })];
}

function* gProjection(base: P): Gen {
  for (const key of ['GlobalSecondaryIndexes', 'LocalSecondaryIndexes']) {
    for (const [i] of (Array.isArray(base[key]) ? base[key] : []).entries()) {
      for (const type of ['ALL', 'KEYS_ONLY', 'INCLUDE', 'all', '']) {
        for (const nk of [undefined, [], ['x'], attrs(20), attrs(21), ['x', 'x'], [hashName(base)]]) {
          yield ['projection', set(base, (p) => { p[key][i].Projection = { ProjectionType: type, ...(nk === undefined ? {} : { NonKeyAttributes: nk }) }; })];
        }
      }
      yield ['projection', set(base, (p) => { p[key][i].Projection = {}; })];
      yield ['projection', set(base, (p) => { p[key][i].Projection = { NonKeyAttributes: ['x'] }; })];
    }
  }
}

function* gIndexes(base: P): Gen {
  // GSI の数（20 は調整可能な既定値。エミュレータだけの比較）と名前
  for (const n of [1, 2, 20, 21]) {
    yield ['gsi-count', set(base, (p) => {
      p.GlobalSecondaryIndexes = Array.from({ length: n }, (_, i) => gsi(`g${i}`, `gk${i}`));
      for (let i = 0; i < n; i++) withAttr(p, `gk${i}`);
      if (p.BillingMode === 'PROVISIONED') for (const g of p.GlobalSecondaryIndexes) g.ProvisionedThroughput = { ReadCapacityUnits: 1, WriteCapacityUnits: 1 };
    })];
  }
  for (const n of [1, 5, 6]) {
    yield ['lsi-count', set(base, (p) => {
      withRange(p);
      p.LocalSecondaryIndexes = Array.from({ length: n }, (_, i) => lsi(`l${i}`, hashName(p), `lk${i}`));
      for (let i = 0; i < n; i++) withAttr(p, `lk${i}`);
    })];
  }
  for (const name of ['ab', 'abc', 'a'.repeat(255), 'a'.repeat(256), 'a b', '']) {
    yield ['index-name', set(base, (p) => { withAttr(p, 'gk'); p.GlobalSecondaryIndexes = [gsi(name, 'gk')]; if (p.BillingMode === 'PROVISIONED') provisionedMode(p); })];
  }
  // 名前の重複（GSI 同士、LSI 同士、GSI と LSI）
  yield ['index-duplicate', set(base, (p) => { withAttr(p, 'gk'); p.GlobalSecondaryIndexes = [gsi('ix', 'gk'), gsi('ix', 'gk')]; if (p.BillingMode === 'PROVISIONED') provisionedMode(p); })];
  yield ['index-duplicate', set(base, (p) => { withRange(p); withAttr(p, 'lk'); p.LocalSecondaryIndexes = [lsi('ix', hashName(p), 'lk'), lsi('ix', hashName(p), 'lk')]; })];
  yield ['index-duplicate', set(base, (p) => {
    withRange(p); withAttr(p, 'lk'); withAttr(p, 'gk');
    p.LocalSecondaryIndexes = [lsi('ix', hashName(p), 'lk')];
    p.GlobalSecondaryIndexes = [gsi('ix', 'gk')];
    if (p.BillingMode === 'PROVISIONED') provisionedMode(p);
  })];
  // LSI の形: 表と違う HASH、RANGE 無し、RANGE が表と同じ、HASH 無し
  for (const [kind, ks] of [
    ['lsi-shape', (_h: string) => [{ AttributeName: 'other', KeyType: 'HASH' }, { AttributeName: 'lk', KeyType: 'RANGE' }]],
    ['lsi-shape', (h: string) => [{ AttributeName: h, KeyType: 'HASH' }]],
    ['lsi-shape', (h: string) => [{ AttributeName: h, KeyType: 'HASH' }, { AttributeName: 'sk', KeyType: 'RANGE' }]],
    ['lsi-shape', (_h: string) => [{ AttributeName: 'lk', KeyType: 'RANGE' }]],
  ] as const) {
    yield [kind, set(base, (p) => {
      withRange(p); withAttr(p, 'lk'); withAttr(p, 'other');
      p.LocalSecondaryIndexes = [{ IndexName: 'lsi1', KeySchema: ks(hashName(p)), Projection: { ProjectionType: 'KEYS_ONLY' } }];
    })];
  }
  // LSI を HASH だけの表に
  yield ['lsi-shape', set(base, (p) => {
    const h = hashName(p);
    p.KeySchema = [{ AttributeName: h, KeyType: 'HASH' }]; withAttr(p, 'lk');
    p.LocalSecondaryIndexes = [lsi('lsi1', h, 'lk')];
  })];
  // GSI の鍵: 未定義の属性、RANGE 付き、RANGE が先
  yield ['gsi-shape', set(base, (p) => { p.GlobalSecondaryIndexes = [gsi('g', 'undefinedAttr')]; if (p.BillingMode === 'PROVISIONED') provisionedMode(p); })];
  yield ['gsi-shape', set(base, (p) => {
    withAttr(p, 'gk'); withAttr(p, 'gr');
    p.GlobalSecondaryIndexes = [{ ...gsi('g', 'gk'), KeySchema: [{ AttributeName: 'gr', KeyType: 'RANGE' }, { AttributeName: 'gk', KeyType: 'HASH' }] }];
    if (p.BillingMode === 'PROVISIONED') provisionedMode(p);
  })];
  // 射影する非キー属性の合計（全インデックスで 100）
  for (const total of [100, 101]) {
    yield ['projection-total', set(base, (p) => {
      const n = Math.ceil(total / 20);
      p.GlobalSecondaryIndexes = Array.from({ length: n }, (_, i) => {
        const count = Math.min(20, total - i * 20);
        return gsi(`g${i}`, `gk${i}`, 'INCLUDE', attrs(count, `n${i}_`));
      });
      for (let i = 0; i < n; i++) withAttr(p, `gk${i}`);
      if (p.BillingMode === 'PROVISIONED') provisionedMode(p);
    })];
    // 同じ名前の重複は 1 つと数えるか
    yield ['projection-total', set(base, (p) => {
      const n = Math.ceil(total / 20);
      p.GlobalSecondaryIndexes = Array.from({ length: n }, (_, i) => gsi(`g${i}`, `gk${i}`, 'INCLUDE', attrs(Math.min(20, total - i * 20), 'n')));
      for (let i = 0; i < n; i++) withAttr(p, `gk${i}`);
      if (p.BillingMode === 'PROVISIONED') provisionedMode(p);
    })];
  }
}

function* gVector(base: P): Gen {
  const vi = (over: Record<string, unknown> = {}) => ({
    IndexName: 'vec', VectorAttribute: { AttributeName: 'emb' }, Projection: { ProjectionType: 'KEYS_ONLY' }, Dimensions: 3, DistanceFunction: 'COSINE', ...over,
  });
  for (const over of [{}, { Dimensions: 0 }, { Dimensions: 1 }, { Dimensions: 4096 }, { Dimensions: 4097 }, { DistanceFunction: 'DOT_PRODUCT' },
    { DistanceFunction: 'EUCLIDEAN' }, { DistanceFunction: 'cosine' }, { Projection: { ProjectionType: 'ALL' } },
    { VectorAttribute: { AttributeName: hashName(base) } }]) {
    yield ['vector', set(base, (p) => { onDemandMode(p); p.VectorIndexes = [vi(over)]; })];
  }
  yield ['vector', set(base, (p) => { provisionedMode(p); p.VectorIndexes = [vi()]; })];
  yield ['vector', set(base, (p) => { delete p.BillingMode; delete p.ProvisionedThroughput; p.VectorIndexes = [vi()]; })];
}

function* gPolicy(base: P): Gen {
  const principal = { AWS: { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:root' } };
  const stmt = (over: Record<string, unknown> = {}) => ({ Effect: 'Allow', Principal: principal, Action: 'dynamodb:GetItem', Resource: '*', ...over });
  const docs: any[] = [
    { Version: '2012-10-17', Statement: [stmt()] },
    { Version: '2012-10-17', Statement: [(({ Principal: _p, ...s }) => s)(stmt())] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: '*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: { AWS: '*' } })] },
    { Version: '2012-10-17', Statement: [stmt({ Effect: 'Deny' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'dynamodb:*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 's3:GetObject' })] },
    { Version: '2012-10-17', Statement: [(({ Resource: _r, ...s }) => s)(stmt())] },
    { Version: '2012-10-17', Statement: [(({ Action: _a, ...s }) => s)(stmt())] },
    { Statement: [stmt()] },
    { Version: '2012-10-17', Statement: [] },
    { Version: '2012-10-17', Statement: [stmt({ NotPrincipal: principal })] },
  ];
  for (const d of docs) yield ['resource-policy', set(base, (p) => { p.ResourcePolicy = { PolicyDocument: clone(d) }; })];
}

function* gMisc(base: P): Gen {
  yield ['deletion-protection', set(base, (p) => { p.DeletionProtectionEnabled = true; })];
  for (const tags of [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }], [{ Key: '', Value: 'v' }], [{ Key: 'k', Value: '' }],
    [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }],
    Array.from({ length: 50 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })), Array.from({ length: 51 }, (_, i) => ({ Key: `k${i}`, Value: 'v' }))]) {
    yield ['tags', set(base, (p) => { p.Tags = clone(tags); })];
  }
}

type Generator = (base: P) => Gen;

/**
 * ルールごとに回す生成器。エミュレータの DescribeTable は表が ACTIVE になるまで（約 3 秒）返らないので、受理される
 * 変異体 1 つに 3 秒かかる。全部の生成器を全ルールに回すと同じ変異体を何度も測るだけなので、ルールの論点に近いものに絞る。
 * 省略（gOmission）は全ルールに回す。
 */
const TOPICS: readonly [RegExp, readonly Generator[]][] = [
  [/attribute-definitions|attribute-type|duplicate-attribute/, [gAttributes, gKeySchema]],
  [/key-schema/, [gKeySchema, gAttributes]],
  [/lsi-attribute-definitions|lsi-count|lsi-shape|duplicate-index-name/, [gIndexes]],
  [/billing-throughput|ondemand-throughput-billing|billing-mode-value|throughput-minimum/, [gBilling, gOnDemandThroughput]],
  [/projection-nonkey|projection-type/, [gProjection, gIndexes]],
  [/stream-view-type/, [gStream]],
  [/contributor-insights/, [gInsights, gMisc]],
  [/pitr/, [gPitr, gStream]],
  [/sse-type/, [gSse, gMisc]],
  [/table-class/, [gTableClass, gStream]],
  [/table-name/, [gTableName]],
  [/ttl/, [gTtl, gMisc]],
  [/vector-index/, [gVector, gBilling]],
  [/warm-throughput/, [gWarm, gBilling]],
  [/resource-policy/, [gPolicy]],
];

export function generatorsFor(ruleId: string): Generator[] {
  const out: Generator[] = [gOmission];
  for (const [re, gs] of TOPICS) if (re.test(ruleId)) for (const g of gs) if (!out.includes(g)) out.push(g);
  return out;
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, DynamoDBClient>();
function ddb(conn: EmulatorConnection): DynamoDBClient {
  let c = clients.get(conn);
  if (!c) {
    c = new DynamoDBClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const randomName = () => `pfd-${randomBytes(8).toString('hex')}`;

/** 接続ごとのエミュレータのアカウント（使い捨ての表の ARN から読む。STS のクライアントを足さないため）。 */
const accounts = new WeakMap<EmulatorConnection, Promise<string>>();
function accountOf(conn: EmulatorConnection): Promise<string> {
  let a = accounts.get(conn);
  if (!a) {
    a = (async () => {
      const client = ddb(conn);
      const name = randomName();
      const out = await client.send(new CreateTableCommand({
        TableName: name, BillingMode: 'PAY_PER_REQUEST',
        AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }], KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
      }));
      await dropTable(client, name, false);
      const account = /^arn:[^:]+:dynamodb:[^:]*:(\d{12}):/.exec(out.TableDescription?.TableArn ?? '')?.[1];
      if (!account) throw new Error(`emulator-sweep: cannot read the account from ${out.TableDescription?.TableArn}`);
      return account;
    })();
    accounts.set(conn, a);
  }
  return a;
}

async function waitActive(client: DynamoDBClient, name: string): Promise<any> {
  for (let i = 0; i < 100; i++) {
    const d = (await client.send(new DescribeTableCommand({ TableName: name }))).Table;
    const indexesReady = (d?.GlobalSecondaryIndexes ?? []).every((g) => g.IndexStatus === undefined || g.IndexStatus === 'ACTIVE');
    if (d?.TableStatus === 'ACTIVE' && indexesReady) return d;
    await sleep(100);
  }
  throw new Error(`table ${name} did not become ACTIVE`);
}

/**
 * 削除保護を外して消す。wait なら名前が空くまで待つ（テンプレートが名前を書く変異体は続けて同じ名前を使う。
 * エミュレータの DELETING は 2 秒ほど続くので、乱数の名前では待たない）。
 */
async function dropTable(client: DynamoDBClient, name: string, wait: boolean): Promise<void> {
  await client.send(new UpdateTableCommand({ TableName: name, DeletionProtectionEnabled: false })).catch(() => undefined);
  try {
    await client.send(new DeleteTableCommand({ TableName: name }));
  } catch (e) {
    if (serviceError(e)?.code === 'ResourceNotFoundException') return;
    // まだ CREATING / UPDATING なら ACTIVE を待ってもう一度（エミュレータの DescribeTable は ACTIVE まで返らない）
    await waitActive(client, name).catch(() => undefined);
    await client.send(new UpdateTableCommand({ TableName: name, DeletionProtectionEnabled: false })).catch(() => undefined);
    await client.send(new DeleteTableCommand({ TableName: name })).catch(() => undefined);
  }
  if (!wait) return;
  for (let i = 0; i < 100; i++) {
    try {
      await client.send(new DescribeTableCommand({ TableName: name }));
    } catch (e) {
      if (serviceError(e)?.code === 'ResourceNotFoundException') return;
    }
    await sleep(100);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let plan: TablePlan;
  try {
    plan = mapTable(tableOf(template).props);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = ddb(conn);
  let account: string;
  try {
    account = await accountOf(conn);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'account', errorMessage: String((e as Error).message) };
  }
  const name: string = plan.create.TableName ?? randomName();
  const input = clone(plan.create);
  input.TableName = name;
  if (typeof input.ResourcePolicy === 'string') input.ResourcePolicy = input.ResourcePolicy.split(ACCOUNT_TOKEN).join(account);
  const inconclusive = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  /** サービスの拒否なら rejected（どの段か付きで）、答えが無ければ inconclusive。 */
  const step = async (stage: string, f: () => Promise<unknown>): Promise<EmulatorOutcome | undefined> => {
    try {
      await f();
      return undefined;
    } catch (e) {
      const se = serviceError(e);
      if (!se) return inconclusive(stage, e);
      if (se.status === 501 || se.code === 'NotImplemented' || se.code === 'UnknownOperationException') {
        return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      }
      if (se.status >= 500) return inconclusive(stage, e);
      return { outcome: 'rejected', stage, errorCode: se.code, errorMessage: se.message };
    }
  };
  // 前の呼び出しが残した同名の表（テンプレートが TableName を書く変異体）を先に消す
  if (plan.create.TableName !== undefined && name.length >= 3 && name.length <= 255) await dropTable(client, name, true).catch(() => undefined);
  let created = false;
  try {
    const c = await step('create_table', async () => { await client.send(new CreateTableCommand(input as any)); created = true; });
    if (c) return c;
    // 後続の Update* は ACTIVE になってから（CREATING の表には ResourceInUseException）。エミュレータは ACTIVE まで
    // 3 秒ほどかかるので、後続の呼び出しが無ければ待たない（往復の DescribeTable は CREATING でも同じ形で返る）
    const followUps = plan.ttl !== undefined || plan.pitr !== undefined || plan.contributorInsights !== undefined;
    if (followUps) {
      try {
        await waitActive(client, name);
      } catch (e) {
        return inconclusive('wait_active', e);
      }
    }
    if (plan.ttl) {
      const r = await step('update_time_to_live', () => client.send(new UpdateTimeToLiveCommand({ TableName: name, TimeToLiveSpecification: plan.ttl as any })));
      if (r) return r;
    }
    if (plan.pitr) {
      const r = await step('update_continuous_backups', () => client.send(new UpdateContinuousBackupsCommand({
        TableName: name, PointInTimeRecoverySpecification: plan.pitr as any,
      })));
      if (r) return r;
    }
    for (const ci of plan.contributorInsights ?? []) {
      const r = await step('update_contributor_insights', () => client.send(new UpdateContributorInsightsCommand({ TableName: name, ...ci } as any)));
      if (r) return r;
    }
    // 往復
    const actual: Record<string, any> = {};
    try {
      const d = (await client.send(new DescribeTableCommand({ TableName: name }))).Table!;
      actual.create = describeView(d);
      if (input.Tags !== undefined) actual.create.Tags = byName((await client.send(new ListTagsOfResourceCommand({ ResourceArn: d.TableArn }))).Tags ?? [], 'Key');
      if (input.ResourcePolicy !== undefined) {
        const pol = await client.send(new GetResourcePolicyCommand({ ResourceArn: d.TableArn }));
        actual.create.ResourcePolicy = pol.Policy ? JSON.parse(pol.Policy) : undefined;
      }
      if (plan.ttl) {
        const t = (await client.send(new DescribeTimeToLiveCommand({ TableName: name }))).TimeToLiveDescription;
        actual.ttl = { Enabled: ['ENABLED', 'ENABLING'].includes(String(t?.TimeToLiveStatus)), AttributeName: t?.AttributeName };
      }
      if (plan.pitr) {
        const b = (await client.send(new DescribeContinuousBackupsCommand({ TableName: name }))).ContinuousBackupsDescription?.PointInTimeRecoveryDescription;
        actual.pitr = { PointInTimeRecoveryEnabled: b?.PointInTimeRecoveryStatus === 'ENABLED', RecoveryPeriodInDays: b?.RecoveryPeriodInDays };
      }
      if (plan.contributorInsights) {
        actual.contributorInsights = [];
        for (const ci of plan.contributorInsights) {
          const o = await client.send(new DescribeContributorInsightsCommand({ TableName: name, ...(ci.IndexName ? { IndexName: ci.IndexName } : {}) }));
          actual.contributorInsights.push({
            ...(o.IndexName ? { IndexName: o.IndexName } : {}),
            ContributorInsightsAction: ['ENABLED', 'ENABLING'].includes(String(o.ContributorInsightsStatus)) ? 'ENABLE' : 'DISABLE',
            ContributorInsightsMode: o.ContributorInsightsMode,
          });
        }
      }
    } catch (e) {
      return inconclusive('describe', e);
    }
    return {
      outcome: 'accepted',
      roundTripMismatches: subsetMismatches(canonicalJson(expectedView(plan, name, account)), canonicalJson(actual)),
    };
  } finally {
    if (created) await dropTable(client, name, plan.create.TableName !== undefined).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const D = 'pf-dynamodb-';

export const dynamodbTable: ApiFamily = {
  name: 'dynamodb-table',
  resourceTypes: ['AWS::DynamoDB::Table'],
  // AWS::DynamoDB::Table を読むルール。GlobalTable（レプリカを複数リージョンに置く。CreateTable 1 回に写らない）は対象外
  selectRules: (ids) => ids.filter((id) => id.startsWith(D) && !id.startsWith(`${D}global-table-`)).sort(),
  translationLoss: {},
  notApplicable: {
    [`${D}import-csv-delimiter`]: 'ImportSourceSpecification is ImportTable from S3 data, not CreateTable',
    [`${D}import-format-options`]: 'ImportSourceSpecification is ImportTable from S3 data, not CreateTable',
    [`${D}kinesis-precision`]: 'KinesisStreamSpecification is EnableKinesisStreamingDestination against a Kinesis stream, not CreateTable',
    [`${D}kinesis-stream-region`]: 'KinesisStreamSpecification needs a Kinesis stream in another Region (a probe custom resource), not CreateTable',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput: (template) => mapTable(tableOf(template).props),
  canonical: (apiInput) => canonicalJson(apiInput),
  call,
  *mutants(ruleId, pass, fail): Iterable<Mutant> {
    const passProps = tableOf(pass).props;
    yield ['base-pass', pass];
    yield ['base-fail', withProps(pass, tableOf(fail).props)];
    for (const g of generatorsFor(ruleId)) for (const [kind, p] of g(passProps)) yield [kind, withProps(pass, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const props = tableOf(template).props;
    if (!isObj(props)) return;
    const v = (p: any) => withProps(template, p);
    for (const k of Object.keys(props)) {
      if (k === 'KeySchema' || k === 'AttributeDefinitions') continue;
      yield [`remove ${k}`, v(set(props, (p) => delete p[k]))];
    }
    for (const k of Object.keys(props)) {
      if (isObj(props[k])) for (const f of Object.keys(props[k])) yield [`remove ${k}.${f}`, v(set(props, (p) => delete p[k][f]))];
    }
    for (const key of ['GlobalSecondaryIndexes', 'LocalSecondaryIndexes', 'VectorIndexes', 'AttributeDefinitions', 'Tags']) {
      const xs = Array.isArray(props[key]) ? props[key] : [];
      if (xs.length > 1) for (let i = 0; i < xs.length; i++) yield [`remove ${key}[${i}]`, v(set(props, (p) => p[key].splice(i, 1)))];
      for (const [i, ix] of xs.entries()) {
        if (!isObj(ix)) continue;
        for (const f of Object.keys(ix)) {
          if (f === 'IndexName' || f === 'KeySchema' || f === 'AttributeName') continue;
          yield [`remove ${key}[${i}].${f}`, v(set(props, (p) => delete p[key][i][f]))];
        }
      }
    }
  },
  focus: (template) => tableOf(template).props,
};
