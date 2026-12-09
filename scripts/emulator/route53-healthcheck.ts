/**
 * emulator-sweep の Route 53 ヘルスチェック ファミリー（AWS::Route53::HealthCheck の HealthCheckConfig -> CreateHealthCheck）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの対象ヘルスチェック（論理 ID `HC`、無ければ他のヘルスチェックから
 * 参照されていない唯一のもの）の HealthCheckConfig を CreateHealthCheck の入力に写し、参照している前提リソースを先に作る:
 *   - ChildHealthChecks の Ref / Fn::GetAtt [<AWS::Route53::HealthCheck>, HealthCheckId]
 *       -> そのヘルスチェックを（その子も含めて）先に CreateHealthCheck し、返った Id に置き換える
 *   - ChildHealthChecks の文字列リテラル -> そのまま送る（本物の AWS もエミュレータも、存在しない ID を拒否する）
 *   - AlarmIdentifier.Name の Ref <AWS::CloudWatch::Alarm> -> そのアラームの AlarmName（Fn::Sub の ${AWS::StackName} は
 *       固定のスタック名に展開）。アラーム自体はエミュレータに作らない: エミュレータの Route 53 はアラームを引かない
 *       （存在しない名前でも受理する。1.0.1111 で実測）。アラームの中身に掛かる制約は translationLoss に置く
 *   - AlarmIdentifier.Region の Ref AWS::Region -> us-east-1
 * 項目名は CloudFormation と API で同じ。整数・真偽値は CloudFormation と同じく文字列リテラルも受けて型をそろえる。
 * 未知のプロパティ（HealthCheckTags を含む）、それ以外の組み込み関数、対象から参照されないリソース、知らないリソースタイプは
 * MapperError。黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる。
 *
 * CallerReference は呼び出しごとに一意（同じ値は削除後も数日再利用できない）。作ったヘルスチェックは Get の往復の後、
 * 対象 -> 前提の順にすべて消す。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-route-53 は list-refresh テスト用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateHealthCheckCommand,
  DeleteHealthCheckCommand,
  GetHealthCheckCommand,
  Route53Client,
} from '@aws-sdk/client-route-53';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- mapper

const HC_TYPE = 'AWS::Route53::HealthCheck';
const ALARM_TYPE = 'AWS::CloudWatch::Alarm';
/** Fn::Sub の ${AWS::StackName} に使う固定のスタック名。 */
export const STACK_NAME = 'cdkpf-emu';
const REGION = 'us-east-1';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

/** 整数。CloudFormation と同じく "80" のような文字列リテラルも整数にする。 */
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

function strList(v: unknown, where: string): string[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((x, i) => str(x, `${where}[${i}]`));
}

/** 子ヘルスチェックの参照。call が実体の Id に置き換える。 */
export interface ChildRef { readonly ref: string }
/** 占位 ID の子。call が代役を作って置き換える。 */
export interface ChildLiteral { readonly literal: string }
export type Child = ChildRef | ChildLiteral;

const STRING_FIELDS = ['FullyQualifiedDomainName', 'IPAddress', 'InsufficientDataHealthStatus', 'ResourcePath', 'RoutingControlArn', 'SearchString', 'Type'] as const;
const INT_FIELDS = ['FailureThreshold', 'HealthThreshold', 'Port', 'RequestInterval'] as const;
// Disabled は API だけの項目（CloudFormation のスキーマに無い）ので MapperError になる
const BOOL_FIELDS = ['EnableSNI', 'Inverted', 'MeasureLatency'] as const;
const CONFIG_FIELDS = [...STRING_FIELDS, ...INT_FIELDS, ...BOOL_FIELDS, 'AlarmIdentifier', 'ChildHealthChecks', 'Regions'];

/** CloudFormation の Ref / Fn::GetAtt [x, HealthCheckId] -> 論理 ID。それ以外は undefined。 */
function hcRef(v: unknown): string | undefined {
  if (!isObj(v)) return undefined;
  if (Object.keys(v).length === 1 && typeof v.Ref === 'string') return v.Ref;
  const ga = v['Fn::GetAtt'];
  if (Object.keys(v).length === 1 && Array.isArray(ga) && ga.length === 2 && ga[1] === 'HealthCheckId' && typeof ga[0] === 'string') return ga[0];
  if (Object.keys(v).length === 1 && typeof ga === 'string' && ga.endsWith('.HealthCheckId')) return ga.slice(0, -'.HealthCheckId'.length);
  return undefined;
}

/** AlarmName のリテラル（Fn::Sub の ${AWS::StackName} だけ展開する）。無ければ論理 ID から作る。 */
function alarmName(resources: Record<string, any>, id: string): string {
  const name = resources[id]?.Properties?.AlarmName;
  if (name === undefined) return `${STACK_NAME}-${id}`;
  if (typeof name === 'string') return name;
  if (isObj(name) && Object.keys(name).length === 1 && typeof name['Fn::Sub'] === 'string') {
    const s = name['Fn::Sub'].replace(/\$\{AWS::StackName\}/g, STACK_NAME);
    if (/\$\{/.test(s)) throw new MapperError(`${id}.AlarmName: Fn::Sub with variables other than AWS::StackName: ${name['Fn::Sub']}`);
    return s;
  }
  throw new MapperError(`${id}.AlarmName: not a literal or a Fn::Sub string: ${JSON.stringify(name)}`);
}

export type MappedConfig = Record<string, unknown>;

/**
 * CloudFormation の HealthCheckConfig -> CreateHealthCheck の HealthCheckConfig。子は ChildRef / ChildLiteral のまま
 * （call が実体に置き換える）。resources は参照を解くためのテンプレートの Resources。
 */
export function mapConfig(cfg: unknown, resources: Record<string, any> = {}, where = 'HealthCheckConfig'): MappedConfig {
  if (!isObj(cfg)) throw new MapperError(`${where}: not an object`);
  only(cfg, CONFIG_FIELDS, where);
  const out: MappedConfig = {};
  for (const k of STRING_FIELDS) if (cfg[k] !== undefined) out[k] = str(cfg[k], `${where}.${k}`);
  for (const k of INT_FIELDS) if (cfg[k] !== undefined) out[k] = int(cfg[k], `${where}.${k}`);
  for (const k of BOOL_FIELDS) if (cfg[k] !== undefined) out[k] = bool(cfg[k], `${where}.${k}`);
  if (cfg.Regions !== undefined) out.Regions = strList(cfg.Regions, `${where}.Regions`);
  if (cfg.ChildHealthChecks !== undefined) {
    if (!Array.isArray(cfg.ChildHealthChecks)) throw new MapperError(`${where}.ChildHealthChecks: not a list`);
    out.ChildHealthChecks = cfg.ChildHealthChecks.map((c: unknown, i: number): Child => {
      const w = `${where}.ChildHealthChecks[${i}]`;
      if (typeof c === 'string') return { literal: c };
      const id = hcRef(c);
      if (id === undefined) throw new MapperError(`${w}: not a string literal or a reference to a health check: ${JSON.stringify(c)}`);
      if (resources[id]?.Type !== HC_TYPE) throw new MapperError(`${w}: ${id} is not an ${HC_TYPE} of the template`);
      return { ref: id };
    });
  }
  if (cfg.AlarmIdentifier !== undefined) {
    const w = `${where}.AlarmIdentifier`;
    const a = cfg.AlarmIdentifier;
    if (!isObj(a)) throw new MapperError(`${w}: not an object`);
    only(a, ['Name', 'Region'], w);
    const ai: Record<string, string> = {};
    if (a.Name !== undefined) {
      if (isObj(a.Name) && Object.keys(a.Name).length === 1 && typeof a.Name.Ref === 'string') {
        if (resources[a.Name.Ref]?.Type !== ALARM_TYPE) throw new MapperError(`${w}.Name: ${a.Name.Ref} is not an ${ALARM_TYPE} of the template`);
        ai.Name = alarmName(resources, a.Name.Ref);
      } else {
        ai.Name = str(a.Name, `${w}.Name`);
      }
    }
    if (a.Region !== undefined) {
      ai.Region = isObj(a.Region) && Object.keys(a.Region).length === 1 && a.Region.Ref === 'AWS::Region' ? REGION : str(a.Region, `${w}.Region`);
    }
    out.AlarmIdentifier = ai;
  }
  return out;
}

// ---------------------------------------------------------------- plan (template -> prerequisites + target)

/** 作る順（前提 -> 対象）に並べたヘルスチェック。最後が対象。 */
export interface HealthCheckPlan {
  readonly target: string;
  readonly order: readonly string[];
  readonly configs: Readonly<Record<string, MappedConfig>>;
}

/** 対象: 論理 ID `HC`、無ければ他のヘルスチェックから参照されていない唯一のヘルスチェック。 */
export function targetOf(template: any): string {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const hcs = Object.keys(resources).filter((k) => resources[k]?.Type === HC_TYPE);
  if (!hcs.length) throw new MapperError(`no ${HC_TYPE} in the template`);
  if (hcs.includes('HC')) return 'HC';
  const referenced = new Set<string>();
  for (const k of hcs) {
    const cs = resources[k]?.Properties?.HealthCheckConfig?.ChildHealthChecks;
    if (Array.isArray(cs)) for (const c of cs) { const r = hcRef(c); if (r) referenced.add(r); }
  }
  const roots = hcs.filter((k) => !referenced.has(k));
  if (roots.length !== 1) throw new MapperError(`expected one top-level health check, found ${roots.join(', ') || 'none'}`);
  return roots[0];
}

export function plan(template: any): HealthCheckPlan {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const target = targetOf(template);
  const configs: Record<string, MappedConfig> = {};
  const order: string[] = [];
  const alarms = new Set<string>();
  const visit = (id: string, path: string[]) => {
    if (path.includes(id)) throw new MapperError(`ChildHealthChecks cycle: ${[...path, id].join(' -> ')}`);
    if (configs[id]) return;
    const res = resources[id];
    only(res, ['Type', 'Properties', 'DependsOn'], id);
    if (!isObj(res.Properties)) throw new MapperError(`${id}: no Properties`);
    only(res.Properties, ['HealthCheckConfig'], `${id}.Properties`);
    const cfg = mapConfig(res.Properties.HealthCheckConfig, resources, `${id}.HealthCheckConfig`);
    const an = res.Properties.HealthCheckConfig?.AlarmIdentifier?.Name;
    if (isObj(an) && typeof an.Ref === 'string') alarms.add(an.Ref);
    for (const c of (cfg.ChildHealthChecks as Child[] | undefined) ?? []) if ('ref' in c) visit(c.ref, [...path, id]);
    configs[id] = cfg;
    order.push(id);
  };
  visit(target, []);
  for (const [id, res] of Object.entries(resources)) {
    if (configs[id] || alarms.has(id)) continue;
    // 参照されないアラームは CreateHealthCheck の入力に何も足さない（スタックでは別に作られるだけ）
    if (res?.Type === ALARM_TYPE) { only(res, ['Type', 'Properties', 'DependsOn'], id); continue; }
    throw new MapperError(`resource ${id} (${res?.Type}) is not referenced by the target health check`);
  }
  for (const id of alarms) only(resources[id], ['Type', 'Properties', 'DependsOn'], id);
  return { target, order, configs };
}

/** 比較・重複排除用の API 入力: 対象の設定 + 前提（論理 ID -> 設定）。 */
export function toApiInput(template: any): unknown {
  const p = plan(template);
  const prerequisites: Record<string, MappedConfig> = {};
  for (const id of p.order) if (id !== p.target) prerequisites[id] = p.configs[id];
  return { HealthCheckConfig: p.configs[p.target], ...(Object.keys(prerequisites).length ? { Prerequisites: prerequisites } : {}) };
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, Route53Client>();
function route53(conn: EmulatorConnection): Route53Client {
  let c = clients.get(conn);
  if (!c) {
    c = new Route53Client(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

const callerReference = () => `cdkpf-${randomBytes(12).toString('hex')}`;

/** ChildRef を実体の Id に、ChildLiteral をその文字列に戻した送信用の設定。 */
export function resolveChildren(cfg: MappedConfig, ids: Record<string, string>): MappedConfig {
  if (!Array.isArray(cfg.ChildHealthChecks)) return cfg;
  return {
    ...cfg,
    ChildHealthChecks: (cfg.ChildHealthChecks as Child[]).map((c) => ('ref' in c ? ids[c.ref] : c.literal)),
  };
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let p: HealthCheckPlan;
  try {
    p = plan(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = route53(conn);
  const created: string[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const create = async (cfg: MappedConfig): Promise<string> => {
    const r = await client.send(new CreateHealthCheckCommand({ CallerReference: callerReference(), HealthCheckConfig: cfg as any }));
    const id = r.HealthCheck?.Id;
    if (!id) throw new Error('CreateHealthCheck returned no Id');
    created.push(id);
    return id;
  };
  try {
    const ids: Record<string, string> = {};
    for (const id of p.order) {
      if (id === p.target) continue;
      try {
        ids[id] = await create(resolveChildren(p.configs[id], ids));
      } catch (e) {
        return fail(`prerequisite ${id}`, e);
      }
    }
    const sent = resolveChildren(p.configs[p.target], ids);
    let hcId: string;
    try {
      hcId = await create(sent);
    } catch (e) {
      const se = serviceError(e);
      if (!se) return fail('create', e);
      if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
    }
    let got: any;
    try {
      got = await client.send(new GetHealthCheckCommand({ HealthCheckId: hcId }));
    } catch (e) {
      return fail('get', e);
    }
    return { outcome: 'accepted', roundTripMismatches: subsetMismatches(canonicalJson(sent), canonicalJson(got.HealthCheck?.HealthCheckConfig ?? null)) };
  } finally {
    for (const id of created.reverse()) await client.send(new DeleteHealthCheckCommand({ HealthCheckId: id })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

export function configOf(template: any): Record<string, any> {
  const t = targetOf(template);
  const cfg = template.Resources[t]?.Properties?.HealthCheckConfig;
  if (!isObj(cfg)) throw new MapperError(`${t}: no HealthCheckConfig object`);
  return cfg;
}

/** 補助リソースの論理 ID（変異体が子やアラームを要るときに足す）。 */
export const CHILD = 'CdkpfChild';
export const ALARM = 'CdkpfAlarm';
const CHILD_RESOURCE = { Type: HC_TYPE, Properties: { HealthCheckConfig: { Type: 'HTTP', FullyQualifiedDomainName: 'example.com', Port: 80, RequestInterval: 30, FailureThreshold: 3 } } };
const ALARM_RESOURCE = {
  Type: ALARM_TYPE,
  Properties: {
    AlarmName: { 'Fn::Sub': '${AWS::StackName}-cdkpf' }, Namespace: 'cdkpf', MetricName: 'probe', ComparisonOperator: 'GreaterThanThreshold',
    EvaluationPeriods: 1, Period: 60, Statistic: 'Average', Threshold: 1, TreatMissingData: 'notBreaching',
  },
};

/**
 * 対象の HealthCheckConfig を cfg にしたテンプレート。cfg が参照する補助リソース（CdkpfChild / CdkpfAlarm）は足し、
 * 対象から参照されなくなったリソースは消す（マッパーは参照されないリソースを拒否する）。
 */
export function withConfig(template: any, cfg: Record<string, any>, extraChildren = 0): any {
  const t = clone(template);
  const target = targetOf(template);
  t.Resources[target].Properties.HealthCheckConfig = clone(cfg);
  const refs = JSON.stringify(cfg);
  if (refs.includes(`"${CHILD}"`) && !t.Resources[CHILD]) t.Resources[CHILD] = clone(CHILD_RESOURCE);
  for (let i = 0; i < extraChildren; i++) t.Resources[`${CHILD}${i}`] = clone(CHILD_RESOURCE);
  if (refs.includes(`"${ALARM}"`) && !t.Resources[ALARM]) t.Resources[ALARM] = clone(ALARM_RESOURCE);
  // 到達できないリソースを落とす
  const keep = new Set<string>([target]);
  const walk = (id: string) => {
    const c = t.Resources[id]?.Properties?.HealthCheckConfig;
    if (!isObj(c)) return;
    if (Array.isArray(c.ChildHealthChecks)) for (const x of c.ChildHealthChecks) { const r = hcRef(x); if (r && !keep.has(r) && t.Resources[r]) { keep.add(r); walk(r); } }
    const an = c.AlarmIdentifier?.Name;
    if (isObj(an) && typeof an.Ref === 'string') keep.add(an.Ref);
  };
  walk(target);
  for (const id of Object.keys(t.Resources)) if (!keep.has(id)) delete t.Resources[id];
  for (const id of keep) {
    const d = t.Resources[id]?.DependsOn;
    if (d === undefined) continue;
    const list = (Array.isArray(d) ? d : [d]).filter((x: string) => keep.has(x));
    if (list.length) t.Resources[id].DependsOn = Array.isArray(d) ? list : list[0]; else delete t.Resources[id].DependsOn;
  }
  return t;
}

// ---------------------------------------------------------------- mutants

type Cfg = Record<string, any>;
type Gen = Iterable<readonly [string, Cfg]>;

export const TYPES = ['HTTP', 'HTTPS', 'HTTP_STR_MATCH', 'HTTPS_STR_MATCH', 'TCP', 'CALCULATED', 'CLOUDWATCH_METRIC', 'RECOVERY_CONTROL'];
const ARC = 'arn:aws:route53-recovery-control::123456789012:controlpanel/abcd/routingcontrol/efgh';

/** 型ごとの最小の有効な設定。 */
export function baseFor(type: string): Cfg {
  switch (type) {
    case 'HTTP': case 'TCP': return { Type: type, FullyQualifiedDomainName: 'example.com', Port: 80 };
    case 'HTTPS': return { Type: type, FullyQualifiedDomainName: 'example.com', Port: 443 };
    case 'HTTP_STR_MATCH': return { Type: type, FullyQualifiedDomainName: 'example.com', Port: 80, SearchString: 'ok' };
    case 'HTTPS_STR_MATCH': return { Type: type, FullyQualifiedDomainName: 'example.com', Port: 443, SearchString: 'ok' };
    case 'CALCULATED': return { Type: type, HealthThreshold: 1, ChildHealthChecks: [{ Ref: CHILD }] };
    case 'CLOUDWATCH_METRIC': return { Type: type, AlarmIdentifier: { Name: { Ref: ALARM }, Region: 'us-east-1' }, InsufficientDataHealthStatus: 'Healthy' };
    case 'RECOVERY_CONTROL': return { Type: type, RoutingControlArn: ARC };
    default: throw new Error(type);
  }
}

/** 型をまたいで足してみる項目と代表値（値域の内側・両端・外側）。 */
export const FIELD_VALUES: Record<string, unknown[]> = {
  Port: [80, 1, 65535, 0, 65536],
  IPAddress: ['8.8.8.8', '2001:4860:4860::8888', '10.0.0.10', '127.0.0.1', '169.254.1.1', '192.168.1.1', '172.16.0.1', '100.64.0.1', '203.0.113.10', '0.0.0.0', '::1', 'fd00::1', '256.1.1.1', 'example.com'],
  FullyQualifiedDomainName: ['example.com', 'example.com.', ''],
  ResourcePath: ['/health', '/', '', 'health', '/' + 'a'.repeat(254), '/' + 'a'.repeat(255)],
  SearchString: ['ok', '', 'a'.repeat(255), 'a'.repeat(256)],
  EnableSNI: [true, false],
  MeasureLatency: [true, false],
  Inverted: [true, false],
  RequestInterval: [10, 30, 20, 0, 31],
  FailureThreshold: [1, 3, 10, 0, 11],
  HealthThreshold: [0, 1, 2, 256, -1],
  Regions: [
    ['us-east-1', 'us-west-1', 'eu-west-1'],
    ['us-east-1', 'us-west-1'],
    ['us-east-1', 'us-west-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1', 'ap-southeast-2', 'ap-northeast-1', 'sa-east-1'],
    ['us-east-1', 'us-west-1', 'eu-central-1'],
    ['us-east-1', 'us-east-1', 'us-west-1'],
    [],
  ],
  InsufficientDataHealthStatus: ['Healthy', 'LastKnownStatus', 'Unhealthy', 'healthy', ''],
  AlarmIdentifier: [
    { Name: { Ref: ALARM }, Region: 'us-east-1' },
    { Name: { Ref: ALARM }, Region: 'us-east-1a' },
    { Name: { Ref: ALARM }, Region: 'eu-west-1' },
    { Name: { Ref: ALARM }, Region: 'mars-1' },
    { Name: { Ref: ALARM } },
    { Region: 'us-east-1' },
  ],
  ChildHealthChecks: [[{ Ref: CHILD }], []],
  RoutingControlArn: [ARC, '', 'arn:aws:s3:::bucket'],
  Type: [...TYPES, 'HTTP2', 'http', ''],
};

function* gOmission(base: Cfg): Gen {
  for (const k of Object.keys(base)) { const c = clone(base); delete c[k]; yield ['omission', c]; }
}

function* gValues(base: Cfg): Gen {
  for (const [k, vs] of Object.entries(FIELD_VALUES)) {
    for (const v of vs) { const c = clone(base); c[k] = clone(v); yield [k in base ? `value-${k}` : `added-${k}`, c]; }
  }
}

/** 型ごとの最小設定 + 1 項目。型をまたぐ「この型では指定できない」制約を全部の組で突く。 */
function* gCrossType(): Gen {
  for (const t of TYPES) {
    const base = baseFor(t);
    yield [`type-base-${t}`, base];
    for (const k of Object.keys(base)) if (k !== 'Type') { const c = clone(base); delete c[k]; yield [`type-omission-${t}`, c]; }
    for (const [k, vs] of Object.entries(FIELD_VALUES)) {
      if (k === 'Type' || k in base) continue;
      const c = clone(base); c[k] = clone(vs[0]); yield [`type-added-${t}`, c];
    }
  }
}

const GENERIC = [gOmission, gValues];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-route53-healthcheck-';

export const route53HealthCheck: ApiFamily = {
  name: 'route53-healthcheck',
  resourceTypes: [HC_TYPE, ALARM_TYPE],
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  // CreateHealthCheck の入力はアラームを名前でしか持たない。アラームの統計・周期・式は CloudWatch 側の状態で、
  // Route 53 がそれを引いて判定する。このファミリーはアラームの名前だけを写す（エミュレータの Route 53 は
  // アラームを引かない: 存在しない名前も受理する。1.0.1111 で実測）。
  translationLoss: {
    [`${P}alarm-extended-statistic`]: 'the constraint is on the CloudWatch alarm (ExtendedStatistic), which CreateHealthCheck names but does not carry; the emulator Route 53 does not look the alarm up',
    [`${P}alarm-high-resolution`]: 'the constraint is on the CloudWatch alarm (Period 30), which CreateHealthCheck names but does not carry; the emulator Route 53 does not look the alarm up',
    [`${P}alarm-metric-math`]: 'the constraint is on the CloudWatch alarm (Metrics expression), which CreateHealthCheck names but does not carry; the emulator Route 53 does not look the alarm up',
  },
  notApplicable: {
    // 本物の AWS もエミュレータ（1.0.1111）も、アカウントのヘルスチェックを 200 個までしか作らせない（TooManyHealthChecks、
    // 実測）ので 255 個の子は作れない。fixture の占位 ID は存在しない ID として個数より先に拒否される（meta.yaml の evidence）
    [`${P}childhealthchecks-quota-255`]: 'the 255-child limit sits above the 200 health checks an account may create (the emulator enforces that quota too: TooManyHealthChecks), and the fixture placeholder ids are rejected as nonexistent before the count is checked',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    const passCfg = configOf(pass);
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const g of GENERIC) for (const [kind, c] of g(passCfg)) yield [kind, withConfig(pass, c)];
    for (const [kind, c] of gCrossType()) yield [kind, withConfig(pass, c)];
    if (ruleId === `${P}childhealthchecks-quota-255` || ruleId === `${P}calculated-child-calculated` || passCfg.Type === 'CALCULATED') {
      // 子の数と HealthThreshold の両側（子の上限 255 はアカウントのヘルスチェック上限 200 の先なので測らない。notApplicable 参照）
      for (const n of [1, 2, 3]) {
        const kids = Array.from({ length: n }, (_, i) => ({ Ref: `${CHILD}${i}` }));
        for (const ht of [1, n, n + 1]) yield ['child-count', withConfig(pass, { Type: 'CALCULATED', HealthThreshold: ht, ChildHealthChecks: kids }, n)];
      }
      // 子に CALCULATED / CLOUDWATCH_METRIC / RECOVERY_CONTROL
      for (const t of ['CALCULATED', 'CLOUDWATCH_METRIC', 'RECOVERY_CONTROL']) {
        const tpl = withConfig(pass, { Type: 'CALCULATED', HealthThreshold: 1, ChildHealthChecks: [{ Ref: 'CdkpfInner' }] });
        const inner = baseFor(t);
        tpl.Resources.CdkpfInner = { Type: HC_TYPE, Properties: { HealthCheckConfig: inner } };
        if (JSON.stringify(inner).includes(`"${CHILD}"`)) tpl.Resources[CHILD] = clone(CHILD_RESOURCE);
        if (JSON.stringify(inner).includes(`"${ALARM}"`)) tpl.Resources[ALARM] = clone(ALARM_RESOURCE);
        yield ['child-type', tpl];
      }
      // 同じ子を 2 回
      yield ['child-duplicate', withConfig(pass, { Type: 'CALCULATED', HealthThreshold: 1, ChildHealthChecks: [{ Ref: CHILD }, { Ref: CHILD }] })];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    const cfg = configOf(template);
    for (const k of Object.keys(cfg)) { const n = clone(cfg); delete n[k]; yield [`remove ${k}`, withConfig(template, n)]; }
    if (Array.isArray(cfg.ChildHealthChecks) && cfg.ChildHealthChecks.length > 1) {
      for (let i = 0; i < cfg.ChildHealthChecks.length; i++) {
        const n = clone(cfg); n.ChildHealthChecks.splice(i, 1); yield [`remove ChildHealthChecks[${i}]`, withConfig(template, n)];
      }
    }
    if (Array.isArray(cfg.Regions) && cfg.Regions.length > 0) {
      for (let i = 0; i < cfg.Regions.length; i++) { const n = clone(cfg); n.Regions.splice(i, 1); yield [`remove Regions[${i}]`, withConfig(template, n)]; }
    }
  },
  focus: (template) => toApiInput(template),
};
