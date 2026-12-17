/**
 * emulator-sweep の CloudWatch（アラーム以外）ファミリー:
 *   AWS::CloudWatch::Dashboard       -> PutDashboard（往復は GetDashboard、後片付けは DeleteDashboards）
 *   AWS::CloudWatch::AnomalyDetector -> PutAnomalyDetector（往復は DescribeAnomalyDetectors、後片付けは DeleteAnomalyDetector）
 *   AWS::CloudWatch::InsightRule     -> PutInsightRule（RuleBody -> RuleDefinition。往復は DescribeInsightRules）
 *   AWS::CloudWatch::MetricStream    -> PutMetricStream（往復は GetMetricStream）
 * タグは ListTagsForResource で別に比べる。アラームは cloudwatch-alarm ファミリーが受け持つ。
 *
 * CloudFormation のプロパティ名は API の入力名とほぼ同じで、違うのは 2 つだけ:
 *   - InsightRule の RuleBody -> RuleDefinition
 *   - AnomalyDetector の Configuration.MetricTimeZone -> MetricTimezone
 * ExcludedTimeRanges の StartTime / EndTime は CloudFormation では文字列（"2026-01-01T00:00:00"、タイムゾーン無し =
 * UTC として読む）で、API には時刻として送る。読めない文字列は MapperError。
 * 知らない項目（読み取り専用の Id / Arn / State / CreationDate / LastUpdateDate を含む）は MapperError。黙って捨てない。
 * 組み込み関数は Ref の疑似パラメータ、Fn::Sub（疑似パラメータだけ）、Fn::Join（文字列のリスト）だけを解決する。
 * 名前を書かないダッシュボードとメトリクス ストリームには `cdkpf-<LogicalId>` を付ける（CloudFormation は
 * `<stack>-<LogicalId>-<乱数>` を付ける。決定的な名前にして変異体の重複排除を効かせる）。
 *
 * エミュレータはこのアカウントの状態を 1 呼び出しずつ空に戻す: 作ったものは最後に全部消す（異常検出器は
 * DescribeAnomalyDetectors に出たものを全部消す。名前が無く、ほかに消し漏れを見分ける手が無いため）。
 */
import * as fs from 'fs';
import * as path from 'path';
// scripts/ は開発時だけ走る（client-cloudwatch は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CloudWatchClient,
  DeleteAnomalyDetectorCommand,
  DeleteDashboardsCommand,
  DeleteInsightRulesCommand,
  DeleteMetricStreamCommand,
  DescribeAnomalyDetectorsCommand,
  DescribeInsightRulesCommand,
  GetDashboardCommand,
  GetMetricStreamCommand,
  ListTagsForResourceCommand,
  PutAnomalyDetectorCommand,
  PutDashboardCommand,
  PutInsightRuleCommand,
  PutMetricStreamCommand,
} from '@aws-sdk/client-cloudwatch';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as YAML from 'yaml';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

export const DASHBOARD = 'AWS::CloudWatch::Dashboard';
export const ANOMALY = 'AWS::CloudWatch::AnomalyDetector';
export const INSIGHT = 'AWS::CloudWatch::InsightRule';
export const STREAM = 'AWS::CloudWatch::MetricStream';
const TYPES = [DASHBOARD, ANOMALY, INSIGHT, STREAM];
/** エミュレータのアカウント（ARN に現れる値。実測 1.0.1111）。 */
export const EMULATOR_ACCOUNT = '000000000000';
export const EMULATOR_REGION = 'us-east-1';

// ---------------------------------------------------------------- mapper

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

const PSEUDO: Record<string, string> = {
  'AWS::Region': EMULATOR_REGION,
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
};

function pseudo(target: unknown, where: string): string {
  if (typeof target === 'string' && target in PSEUDO) return PSEUDO[target];
  throw new MapperError(`${where}: unsupported Ref ${JSON.stringify(target)}`);
}

/** 文字列の葉。リテラル、または疑似パラメータの Ref / Fn::Sub、文字列だけの Fn::Join。 */
function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (isObj(v) && Object.keys(v).length === 1) {
    if ('Ref' in v) return pseudo(v.Ref, where);
    if ('Fn::Sub' in v) {
      const s = v['Fn::Sub'];
      if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Sub with a variable map is not supported`);
      return s.replace(/\$\{([^}!]+)\}/g, (_m, name: string) => pseudo(name, where));
    }
    if ('Fn::Join' in v) {
      const j = v['Fn::Join'];
      if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string' || !Array.isArray(j[1])) throw new MapperError(`${where}: malformed Fn::Join`);
      return j[1].map((x: unknown, i: number) => str(x, `${where}[${i}]`)).join(j[0]);
    }
  }
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

function num(v: unknown, where: string, integer: boolean): number {
  const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN;
  if (!Number.isFinite(n) || (integer && !Number.isInteger(n))) throw new MapperError(`${where}: not ${integer ? 'an integer' : 'a number'}: ${JSON.stringify(v)}`);
  return n;
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

/** CloudFormation の日時文字列（タイムゾーンが無ければ UTC）。 */
function time(v: unknown, where: string): Date {
  const s = str(v, where);
  const m = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?$/.exec(s);
  const d = m ? new Date(m[2] ? s : `${s}Z`) : undefined;
  if (!d || Number.isNaN(d.getTime())) throw new MapperError(`${where}: not a date-time: ${JSON.stringify(s)}`);
  return d;
}

type Field = (v: unknown, where: string) => unknown;
const S: Field = (v, w) => str(v, w);
const I: Field = (v, w) => num(v, w, true);
const B: Field = (v, w) => bool(v, w);
const T: Field = (v, w) => time(v, w);
const list = (each: Field): Field => (v, w) => {
  if (!Array.isArray(v)) throw new MapperError(`${w}: not a list`);
  return v.map((x, i) => each(x, `${w}[${i}]`));
};
const SL = list(S);
/** fields: CloudFormation 名 -> [API 名, 変換]（API 名が同じなら変換だけ）。 */
const obj = (fields: Record<string, Field | [string, Field]>): Field => (v, where) => {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  only(v, Object.keys(fields), where);
  const out: Record<string, unknown> = {};
  for (const [k, spec] of Object.entries(fields)) {
    const [name, f] = Array.isArray(spec) ? spec : [k, spec];
    if (v[k] !== undefined) out[name] = f(v[k], `${where}.${k}`);
  }
  return out;
};

const TAGS = list(obj({ Key: S, Value: S }));
const DIMENSIONS = list(obj({ Name: S, Value: S }));
const METRIC_STAT = obj({ Metric: obj({ Dimensions: DIMENSIONS, MetricName: S, Namespace: S }), Period: I, Stat: S, Unit: S });

const DASHBOARD_FIELDS = obj({ DashboardName: S, DashboardBody: S, Tags: TAGS });
const ANOMALY_FIELDS = obj({
  Configuration: obj({ ExcludedTimeRanges: list(obj({ StartTime: T, EndTime: T })), MetricTimeZone: ['MetricTimezone', S] }),
  Dimensions: DIMENSIONS,
  MetricCharacteristics: obj({ PeriodicSpikes: B }),
  MetricMathAnomalyDetector: obj({
    MetricDataQueries: list(obj({ AccountId: S, Expression: S, Id: S, Label: S, MetricStat: METRIC_STAT, Period: I, ReturnData: B })),
  }),
  MetricName: S,
  Namespace: S,
  SingleMetricAnomalyDetector: obj({ AccountId: S, Dimensions: DIMENSIONS, MetricName: S, Namespace: S, Stat: S }),
  Stat: S,
});
const INSIGHT_FIELDS = obj({ ApplyOnTransformedLogs: B, RuleBody: ['RuleDefinition', S], RuleName: S, RuleState: S, Tags: TAGS });
const FILTERS = list(obj({ MetricNames: SL, Namespace: S }));
const STREAM_FIELDS = obj({
  ExcludeFilters: FILTERS,
  FirehoseArn: S,
  IncludeFilters: FILTERS,
  IncludeLinkedAccountsMetrics: B,
  Name: S,
  OutputFormat: S,
  RoleArn: S,
  StatisticsConfigurations: list(obj({ AdditionalStatistics: SL, IncludeMetrics: list(obj({ MetricName: S, Namespace: S })) })),
  Tags: TAGS,
});

export type MiscApi = 'PutDashboard' | 'PutAnomalyDetector' | 'PutInsightRule' | 'PutMetricStream';
export interface MiscCall {
  readonly logicalId: string;
  readonly api: MiscApi;
  readonly input: Record<string, any>;
}

const API: Record<string, MiscApi> = {
  [DASHBOARD]: 'PutDashboard', [ANOMALY]: 'PutAnomalyDetector', [INSIGHT]: 'PutInsightRule', [STREAM]: 'PutMetricStream',
};

/** テンプレート -> API 呼び出しの列（テンプレート順。互いに参照しないので順序に意味は無い）。 */
export function toCalls(template: any): MiscCall[] {
  const resources = template?.Resources;
  if (!isObj(resources)) throw new MapperError('template has no Resources');
  const calls: MiscCall[] = [];
  for (const [id, res] of Object.entries<any>(resources)) {
    const type = String(res?.Type ?? '');
    if (!TYPES.includes(type)) throw new MapperError(`${id}: unsupported resource type ${type}`);
    if (res.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const props = res.Properties ?? {};
    if (!isObj(props)) throw new MapperError(`${id}.Properties: not an object`);
    let input: Record<string, any>;
    if (type === DASHBOARD) {
      input = DASHBOARD_FIELDS(props, id) as Record<string, any>;
      input.DashboardName ??= `cdkpf-${id}`;
    } else if (type === ANOMALY) {
      input = ANOMALY_FIELDS(props, id) as Record<string, any>;
    } else if (type === INSIGHT) {
      input = INSIGHT_FIELDS(props, id) as Record<string, any>;
    } else {
      input = STREAM_FIELDS(props, id) as Record<string, any>;
      input.Name ??= `cdkpf-${id}`;
    }
    calls.push({ logicalId: id, api: API[type], input });
  }
  if (!calls.length) throw new MapperError('no CloudWatch dashboard, anomaly detector, insight rule or metric stream in the template');
  return calls;
}

export const dashboardArn = (name: string) => `arn:aws:cloudwatch::${EMULATOR_ACCOUNT}:dashboard/${name}`;
export const insightRuleArn = (name: string) => `arn:aws:cloudwatch:${EMULATOR_REGION}:${EMULATOR_ACCOUNT}:insight-rule/${name}`;
export const metricStreamArn = (name: string) => `arn:aws:cloudwatch:${EMULATOR_REGION}:${EMULATOR_ACCOUNT}:metric-stream/${name}`;

/** JSON として同じなら同じ（エミュレータが空白を詰めて返しても往復の不一致にしない）。 */
export function sameJsonText(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  try {
    return JSON.stringify(canonicalJson(JSON.parse(a))) === JSON.stringify(canonicalJson(JSON.parse(b)));
  } catch {
    return false;
  }
}

/** 往復比較の見え方（送る入力は変えない）: タグは別に比べ、本文の文字列は JSON として比べるので外す。 */
export function roundTripView(c: MiscCall): Record<string, any> {
  // canonicalJson は深い複製を返す（Date は秒までの ISO 文字列。Describe 側も同じ形にして比べる）
  const v = canonicalJson(c.input) as Record<string, any>;
  delete v.Tags;
  if (c.api === 'PutDashboard') { delete v.DashboardBody; delete v.DashboardName; }
  if (c.api === 'PutInsightRule') {
    return { Name: v.RuleName, State: v.RuleState ?? 'ENABLED', ...(v.ApplyOnTransformedLogs !== undefined ? { ApplyOnTransformedLogs: v.ApplyOnTransformedLogs } : {}) };
  }
  return v;
}

// ---------------------------------------------------------------- template helpers

const idsOf = (template: any, types = TYPES): string[] =>
  Object.entries<any>(template?.Resources ?? {}).filter(([, r]) => types.includes(r?.Type)).map(([id]) => id);

function withProps(template: any, id: string, f: (p: Record<string, any>) => void): any {
  const t = clone(template);
  t.Resources[id].Properties ??= {};
  f(t.Resources[id].Properties);
  return t;
}

/** JSON 文字列のプロパティを読んで書き換える。読めない本文はそのまま（変異を出さない側で判定する）。 */
const parsed = (s: unknown): any => {
  if (typeof s !== 'string') return undefined;
  try { return JSON.parse(s); } catch { return undefined; }
};

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Gen = Iterable<readonly [string, (p: P) => void]>;

const A = EMULATOR_ACCOUNT;
const R = EMULATOR_REGION;
const STATS = ['Average', 'Sum', 'SampleCount', 'Minimum', 'Maximum', 'Avg', 'average', 'p0', 'p50', 'p99', 'p99.9', 'p100', 'p101', 'p-1',
  'P90', 'tm90', 'tm99', 'TM(10%:90%)', 'tm(10%:90%)', 'TM(:90%)', 'TM(10:90)', 'wm99', 'tc90', 'ts90', 'IQM', 'PR(10:90)', 'TS(10%:90%)', ''];
const NAMESPACES = ['AWS/EC2', 'Custom/App', ':bad', 'a:b', 'a b', 'テスト', '', 'x'.repeat(255), 'x'.repeat(256)];
const NAMES = (n: number) => ['', 'x'.repeat(n), 'x'.repeat(n + 1), 'テスト'];

/** ダッシュボード: 名前、本文の形、ウィジェットの各項目。 */
function* dashboardGens(base: P): Gen {
  for (const k of Object.keys(base)) yield ['omission', (p) => { delete p[k]; }];
  for (const v of [...NAMES(255), 'good-name_1', 'bad/name here', 'a b', 'a.b', 'a:b', 'A-Z_0-9']) yield ['dashboard-name', (p) => { p.DashboardName = v; }];
  for (const v of ['', '{}', '[]', 'null', '{not json', '{"widgets":[]}', '{"widgets":{}}', '{"widgets":null}', '{"foo":1}']) {
    yield ['dashboard-body', (p) => { p.DashboardBody = v; }];
  }
  for (const n of [1, 2]) yield ['tags', (p) => { p.Tags = Array.from({ length: n }, (_, i) => ({ Key: `k${i}`, Value: 'v' })); }];
  const body = parsed(base.DashboardBody);
  if (!isObj(body)) return;
  const edit = (f: (b: any) => void) => (p: P) => { const b = parsed(p.DashboardBody); f(b); p.DashboardBody = JSON.stringify(b); };
  for (const [k, v] of [['start', '-PT3H'], ['start', 'bogus'], ['end', '2026-01-01T00:00:00Z'], ['periodOverride', 'auto'], ['periodOverride', 'inherit'],
    ['periodOverride', 'bogus'], ['variables', []], ['bogus', 1]] as const) {
    yield ['dashboard-top', edit((b) => { b[k] = clone(v); })];
  }
  const widgets: any[] = Array.isArray(body.widgets) ? body.widgets : [];
  for (const n of [500, 501]) {
    yield ['widget-count', edit((b) => {
      b.widgets = Array.from({ length: n }, (_, i) => ({ type: 'text', x: 0, y: i, width: 1, height: 1, properties: { markdown: 'x' } }));
    })];
  }
  for (const [i, w] of widgets.entries()) {
    if (!isObj(w)) continue;
    const ew = (f: (w: any) => void) => edit((b) => f(b.widgets[i]));
    for (const k of Object.keys(w)) yield ['omission', ew((x) => { delete x[k]; })];
    for (const v of ['text', 'metric', 'alarm', 'log', 'explorer', 'custom', 'Text', 'bogus', '']) yield ['widget-type', ew((x) => { x.type = v; })];
    for (const v of [-1, 0, 1, 23, 24, 25]) yield ['widget-x', ew((x) => { x.x = v; })];
    for (const v of [-1, 0, 1000, 1001]) yield ['widget-y', ew((x) => { x.y = v; })];
    for (const v of [0, 1, 24, 25]) yield ['widget-width', ew((x) => { x.width = v; x.x = 0; })];
    yield ['widget-width', ew((x) => { x.width = 2; x.x = 23; })];
    for (const v of [0, 1, 1000, 1001]) yield ['widget-height', ew((x) => { x.height = v; })];
    for (const v of [1.5, '6']) yield ['widget-number-type', ew((x) => { x.width = v; })];
    yield ['widget-extra', ew((x) => { x.bogus = 1; })];
    const props = isObj(w.properties) ? w.properties : {};
    const ep = (f: (q: any) => void) => ew((x) => { x.properties ??= {}; f(x.properties); });
    for (const k of Object.keys(props)) yield ['omission', ep((q) => { delete q[k]; })];
    yield ['widget-properties', ew((x) => { x.properties = {}; })];
    if (w.type === 'text') {
      for (const v of ['', 'hi', 'x'.repeat(10000)]) yield ['text-markdown', ep((q) => { q.markdown = v; })];
      for (const v of ['transparent', 'solid', 'bogus', '']) yield ['text-background', ep((q) => { q.background = v; })];
    }
    if (w.type === 'metric') {
      for (const v of [R, 'eu-west-1', 'bogus-1', '']) yield ['metric-region', ep((q) => { q.region = v; })];
      for (const v of [0, 1, 5, 10, 30, 45, 60, 61, 120, 3600, 86400, 86401]) yield ['metric-period', ep((q) => { q.period = v; })];
      for (const v of STATS) yield ['metric-stat', ep((q) => { q.stat = v; })];
      for (const v of ['timeSeries', 'singleValue', 'gauge', 'bar', 'pie', 'table', 'bogus']) yield ['metric-view', ep((q) => { q.view = v; })];
      for (const m of [[], [['AWS/EC2']], [['AWS/EC2', 'CPUUtilization', 'InstanceId']], [['AWS/EC2', 'CPUUtilization', 'InstanceId', 'i-1']],
        [['AWS/EC2', 'CPUUtilization', { stat: 'Avg' }]], [['AWS/EC2', 'CPUUtilization', { period: 45 }]], [[{ expression: 'SUM(METRICS())', id: 'e1' }]],
        [['AWS/EC2', 'CPUUtilization', { id: 'm1' }], [{ expression: 'm1 * 2', id: 'e1' }]], [[{ expression: 'm1 +', id: 'e1' }]], 'bogus']) {
        yield ['metric-metrics', ep((q) => { q.metrics = clone(m); })];
      }
      for (const [lo, hi] of [[0, 100], [100, 10], [10, 10], [-5, 5], [undefined, 5], [5, undefined]]) {
        yield ['metric-yaxis', ep((q) => { q.yAxis = { left: { ...(lo !== undefined ? { min: lo } : {}), ...(hi !== undefined ? { max: hi } : {}) } }; })];
      }
      yield ['metric-yaxis', ep((q) => { q.yAxis = { right: { min: 100, max: 10 } }; })];
      yield ['metric-annotations', ep((q) => { q.annotations = { alarms: [`arn:aws:cloudwatch:${R}:${A}:alarm:x`] }; delete q.metrics; delete q.region; })];
      yield ['metric-annotations', ep((q) => { q.annotations = { horizontal: [{ value: 1 }] }; })];
      yield ['metric-annotations', ep((q) => { q.annotations = { horizontal: [{ label: 'x' }] }; })];
    }
    if (w.type === 'alarm') {
      for (const v of [[], [`arn:aws:cloudwatch:${R}:${A}:alarm:x`], ['x'], Array.from({ length: 100 }, (_, j) => `arn:aws:cloudwatch:${R}:${A}:alarm:x${j}`),
        Array.from({ length: 101 }, (_, j) => `arn:aws:cloudwatch:${R}:${A}:alarm:x${j}`)]) {
        yield ['alarm-alarms', ep((q) => { q.alarms = clone(v); })];
      }
      for (const v of ['stateUpdatedTimestamp', 'default', 'bogus']) yield ['alarm-sortby', ep((q) => { q.sortBy = v; })];
    }
  }
  // ほかの種類のウィジェットを 1 つ足す（本文の形を変えずに、種類ごとの必須項目を見る）
  const add = (w: any) => edit((b) => { if (Array.isArray(b.widgets)) b.widgets.push(clone(w)); });
  const at = { x: 0, y: 100, width: 6, height: 6 };
  for (const w of [
    { type: 'metric', ...at, properties: { metrics: [['AWS/EC2', 'CPUUtilization']], region: R } },
    { type: 'metric', ...at, properties: { metrics: [['AWS/EC2', 'CPUUtilization']] } },
    { type: 'metric', ...at, properties: { region: R } },
    { type: 'alarm', ...at, properties: { alarms: [`arn:aws:cloudwatch:${R}:${A}:alarm:x`] } },
    { type: 'alarm', ...at, properties: {} },
    { type: 'text', ...at, properties: { markdown: 'x' } },
    { type: 'text', ...at, properties: {} },
    { type: 'log', ...at, properties: { query: "SOURCE '/pf/lg' | fields @message", region: R } },
    { type: 'log', ...at, properties: { region: R } },
    { type: 'bogus', ...at, properties: {} },
  ]) yield ['widget-added', add(w)];
}

const RANGE = (s: string, e: string) => ({ StartTime: s, EndTime: e });

/** 異常検出器: 3 つの形（単一メトリクス / 数式 / 旧来のトップレベル）と、その組み合わせ。 */
function* anomalyGens(base: P): Gen {
  for (const k of Object.keys(base)) yield ['omission', (p) => { delete p[k]; }];
  const single = { Namespace: 'AWS/EC2', MetricName: 'CPUUtilization', Stat: 'Average' };
  const math = { MetricDataQueries: [
    { Id: 'm1', ReturnData: false, MetricStat: { Metric: { Namespace: 'AWS/EC2', MetricName: 'CPUUtilization' }, Period: 60, Stat: 'Average' } },
    { Id: 'e1', ReturnData: true, Expression: 'm1', Period: 60 },
  ] };
  yield ['shape', (p) => { delete p.SingleMetricAnomalyDetector; delete p.MetricMathAnomalyDetector; Object.assign(p, clone(single)); }];
  yield ['shape', (p) => { p.SingleMetricAnomalyDetector = clone(single); }];
  yield ['shape', (p) => { p.MetricMathAnomalyDetector = clone(math); }];
  yield ['shape', (p) => { p.Namespace = 'AWS/EC2'; }];
  yield ['shape', (p) => { p.Stat = 'Average'; }];
  yield ['shape', (p) => { for (const k of ['SingleMetricAnomalyDetector', 'MetricMathAnomalyDetector', 'Namespace', 'MetricName', 'Stat', 'Dimensions']) delete p[k]; }];
  for (const r of [[RANGE('2026-01-01T00:00:00', '2026-02-01T00:00:00')], [RANGE('2026-02-01T00:00:00', '2026-01-01T00:00:00')],
    [RANGE('2026-01-01T00:00:00', '2026-01-01T00:00:00')], [RANGE('2026-01-01T00:00:00', '2026-01-01T00:00:01')],
    [RANGE('2026-01-01T00:00:00Z', '2026-02-01T00:00:00Z')], [RANGE('2026-01-01T00:00:00', '2026-02-01T00:00:00'), RANGE('2026-01-15T00:00:00', '2026-03-01T00:00:00')],
    [RANGE('1970-01-01T00:00:00', '1970-01-02T00:00:00')], [RANGE('2099-01-01T00:00:00', '2099-02-01T00:00:00')], []]) {
    yield ['excluded-range', (p) => { p.Configuration = { ...(p.Configuration ?? {}), ExcludedTimeRanges: clone(r) }; }];
  }
  for (const n of [100, 101]) {
    yield ['excluded-range-count', (p) => {
      p.Configuration = { ExcludedTimeRanges: Array.from({ length: n }, (_, i) => RANGE(`2025-01-01T${String(i % 24).padStart(2, '0')}:00:00`, `2025-01-02T${String(i % 24).padStart(2, '0')}:00:00`)) };
    }];
  }
  for (const v of ['UTC', 'America/New_York', 'Asia/Tokyo', 'Bogus/Zone', 'utc', '', 'x'.repeat(51)]) {
    yield ['timezone', (p) => { p.Configuration = { ...(p.Configuration ?? {}), MetricTimeZone: v }; }];
  }
  for (const v of [true, false]) yield ['metric-characteristics', (p) => { p.MetricCharacteristics = { PeriodicSpikes: v }; }];
  const s = isObj(base.SingleMetricAnomalyDetector) ? base.SingleMetricAnomalyDetector : undefined;
  const top = !s && !isObj(base.MetricMathAnomalyDetector) ? base : undefined;
  for (const [where, o] of [['SingleMetricAnomalyDetector', s], ['', top]] as const) {
    if (!o) continue;
    const at = (p: P) => (where ? p[where] : p);
    for (const k of ['Namespace', 'MetricName', 'Stat', 'Dimensions', 'AccountId']) if (where && k in o) yield ['omission', (p) => { delete at(p)[k]; }];
    for (const v of STATS) yield ['stat', (p) => { at(p).Stat = v; }];
    for (const v of NAMESPACES) yield ['namespace', (p) => { at(p).Namespace = v; }];
    for (const v of NAMES(255)) yield ['metric-name', (p) => { at(p).MetricName = v; }];
    for (const n of [30, 31]) yield ['dimensions', (p) => { at(p).Dimensions = Array.from({ length: n }, (_, i) => ({ Name: `d${i}`, Value: 'v' })); }];
    for (const d of [{ Name: '', Value: 'v' }, { Name: 'd', Value: '' }, { Name: 'x'.repeat(256), Value: 'v' }, { Name: 'd', Value: 'x'.repeat(1025) }]) {
      yield ['dimension-value', (p) => { at(p).Dimensions = [clone(d)]; }];
    }
    yield ['dimensions', (p) => { at(p).Dimensions = [{ Name: 'd', Value: 'a' }, { Name: 'd', Value: 'b' }]; }];
    if (where) for (const v of [A, '111122223333', '123', '']) yield ['account-id', (p) => { at(p).AccountId = v; }];
  }
  const m = isObj(base.MetricMathAnomalyDetector) ? base.MetricMathAnomalyDetector : undefined;
  if (!m || !Array.isArray(m.MetricDataQueries)) return;
  const qs: any[] = m.MetricDataQueries;
  const q = (p: P) => p.MetricMathAnomalyDetector.MetricDataQueries;
  for (const [i, x] of qs.entries()) {
    for (const k of Object.keys(x ?? {})) yield ['omission', (p) => { delete q(p)[i][k]; }];
    for (const v of ['m1', 'M1', '1m', 'm-1', 'm_1', '', 'm'.repeat(255), 'm'.repeat(256)]) yield ['query-id', (p) => { q(p)[i].Id = v; }];
    for (const v of [true, false]) yield ['return-data', (p) => { q(p)[i].ReturnData = v; }];
    for (const v of [0, 1, 10, 45, 60, 61, 3600, 86400, 86401]) yield ['period', (p) => { q(p)[i].Period = v; }];
    if (isObj(x?.MetricStat)) {
      for (const v of STATS) yield ['metric-stat', (p) => { q(p)[i].MetricStat.Stat = v; }];
      for (const v of [0, 1, 10, 45, 60, 61, 3600, 86400, 86401]) yield ['period', (p) => { q(p)[i].MetricStat.Period = v; }];
      for (const v of NAMESPACES) yield ['namespace', (p) => { q(p)[i].MetricStat.Metric.Namespace = v; }];
      for (const v of ['Percent', 'Count', 'Bogus', '']) yield ['unit', (p) => { q(p)[i].MetricStat.Unit = v; }];
      yield ['query-shape', (p) => { q(p)[i].Expression = 'm1 * 2'; }];
    }
    if (typeof x?.Expression === 'string') {
      for (const v of ['m1', 'm1 * 2', 'RATE(m1)', 'METRICS()', 'ANOMALY_DETECTION_BAND(m1, 2)', 'm1 +', 'unknown_id', 'FILL(m1, 0)',
        "SEARCH('{AWS/EC2,InstanceId} MetricName=\"CPUUtilization\"', 'Average', 300)", 'SELECT AVG(CPUUtilization) FROM SCHEMA("AWS/EC2", InstanceId)', '']) {
        yield ['expression', (p) => { q(p)[i].Expression = v; }];
      }
    }
    yield ['query-shape', (p) => { q(p)[i].Label = 'label'; }];
    yield ['query-shape', (p) => { q(p)[i].AccountId = '111122223333'; }];
  }
  yield ['duplication', (p) => { q(p).push(clone(q(p)[0])); }];
  yield ['return-data', (p) => { for (const x of q(p)) x.ReturnData = true; }];
  yield ['return-data', (p) => { for (const x of q(p)) x.ReturnData = false; }];
  yield ['return-data', (p) => { for (const x of q(p)) delete x.ReturnData; }];
  yield ['query-count', (p) => { p.MetricMathAnomalyDetector.MetricDataQueries = []; }];
  yield ['query-count', (p) => { p.MetricMathAnomalyDetector.MetricDataQueries = [clone(qs.find((x) => isObj(x?.MetricStat)) ?? qs[0])]; }];
  yield ['query-count', (p) => { p.MetricMathAnomalyDetector.MetricDataQueries = [{ Id: 'e1', ReturnData: true, Expression: 'SUM(METRICS())', Period: 60 }]; }];
  for (const n of [10, 11]) {
    yield ['query-count', (p) => {
      p.MetricMathAnomalyDetector.MetricDataQueries = [
        ...Array.from({ length: n - 1 }, (_, i) => ({ Id: `m${i}`, ReturnData: false,
          MetricStat: { Metric: { Namespace: 'AWS/EC2', MetricName: 'CPUUtilization' }, Period: 60, Stat: 'Average' } })),
        { Id: 'e1', ReturnData: true, Expression: 'SUM(METRICS())', Period: 60 },
      ];
    }];
  }
  yield ['query-count', (p) => { q(p).push({ Id: 'e2', ReturnData: true, Expression: 'm1 * 2', Period: 60 }); }];
}

/** Contributor Insights のルール本文（JSON）を 1 か所ずつ。 */
function* insightGens(base: P): Gen {
  for (const k of Object.keys(base)) yield ['omission', (p) => { delete p[k]; }];
  for (const v of [...NAMES(128), 'a b', 'a/b', 'a.b-c_d', 'a:b']) yield ['rule-name', (p) => { p.RuleName = v; }];
  for (const v of ['ENABLED', 'DISABLED', 'enabled', 'Bogus', '']) yield ['rule-state', (p) => { p.RuleState = v; }];
  for (const v of [true, false]) yield ['transformed-logs', (p) => { p.ApplyOnTransformedLogs = v; }];
  for (const n of [1, 2]) yield ['tags', (p) => { p.Tags = Array.from({ length: n }, (_, i) => ({ Key: `k${i}`, Value: 'v' })); }];
  for (const v of ['', '{}', '[]', '{not json', 'null']) yield ['rule-body', (p) => { p.RuleBody = v; }];
  const body = parsed(base.RuleBody);
  if (!isObj(body)) return;
  const edit = (f: (b: any) => void) => (p: P) => { const b = parsed(p.RuleBody); f(b); p.RuleBody = JSON.stringify(b); };
  for (const k of Object.keys(body)) yield ['omission', edit((b) => { delete b[k]; })];
  for (const s of [{ Name: 'CloudWatchLogRule', Version: 1 }, { Name: 'CloudWatchLogRule', Version: 2 }, { Name: 'CloudWatchLogRule', Version: '1' },
    { Name: 'Bogus', Version: 1 }, { Name: 'CloudWatchLogRule' }, { Version: 1 }, 'CloudWatchLogRule/1']) {
    yield ['schema', edit((b) => { b.Schema = clone(s); })];
  }
  for (const v of ['JSON', 'CLF', 'TEXT', 'json', '']) yield ['log-format', edit((b) => { b.LogFormat = v; })];
  yield ['log-format', edit((b) => { b.LogFormat = 'CLF'; b.Fields = { 1: 'ip', 4: 'status' }; b.Contribution.Keys = ['ip']; })];
  for (const v of [[], ['/pf/insight-probe'], ['/pf/*'], ['*'], [''], ['x'.repeat(512)], ['x'.repeat(513)],
    Array.from({ length: 20 }, (_, i) => `/pf/lg-${i}`), Array.from({ length: 21 }, (_, i) => `/pf/lg-${i}`)]) {
    yield ['log-groups', edit((b) => { b.LogGroupNames = clone(v); })];
  }
  yield ['log-groups', edit((b) => { delete b.LogGroupNames; b.LogGroupARNs = [`arn:aws:logs:${R}:${A}:log-group:/pf/insight-probe`]; })];
  yield ['log-groups', edit((b) => { b.LogGroupARNs = [`arn:aws:logs:${R}:${A}:log-group:/pf/insight-probe`]; })];
  for (const v of ['Count', 'Sum', 'count', 'Average', '']) yield ['aggregate-on', edit((b) => { b.AggregateOn = v; })];
  yield ['aggregate-on', edit((b) => { b.AggregateOn = 'Sum'; b.Contribution.ValueOf = '$.bytes'; })];
  yield ['aggregate-on', edit((b) => { b.AggregateOn = 'Count'; b.Contribution.ValueOf = '$.bytes'; })];
  yield ['unknown-key', edit((b) => { b.Filters = []; })];
  yield ['unknown-key', edit((b) => { b.Bogus = 1; })];
  yield ['unknown-key', edit((b) => { b.Contribution.Bogus = 1; })];
  if (!isObj(body.Contribution)) return;
  for (const k of Object.keys(body.Contribution)) yield ['omission', edit((b) => { delete b.Contribution[k]; })];
  for (const n of [0, 1, 4, 5]) yield ['keys', edit((b) => { b.Contribution.Keys = Array.from({ length: n }, (_, i) => `$.k${i}`); })];
  for (const v of ['ip', '$', '', '$.a.b', 'x'.repeat(300)]) yield ['keys', edit((b) => { b.Contribution.Keys = [v]; })];
  for (const f of [[], [{ Match: '$.status', In: [500] }], [{ Match: '$.status', NotIn: [200] }], [{ Match: '$.status', GreaterThan: 400 }],
    [{ Match: '$.status', LessThan: 400 }], [{ Match: '$.ip', StartsWith: ['10.'] }], [{ Match: '$.ip', EqualTo: 'x' }], [{ Match: '$.ip', IsPresent: true }],
    [{ Match: '$.status' }], [{ In: [500] }], [{ Match: '$.status', Bogus: 1 }], [{ Match: '$.status', In: [500], NotIn: [200] }],
    Array.from({ length: 4 }, (_, i) => ({ Match: `$.f${i}`, IsPresent: true })), Array.from({ length: 5 }, (_, i) => ({ Match: `$.f${i}`, IsPresent: true }))]) {
    yield ['filters', edit((b) => { b.Contribution.Filters = clone(f); })];
  }
}

const FH = (acct = A, region = R, partition = 'aws') => `arn:${partition}:firehose:${region}:${acct}:deliverystream/pf-stream`;
const ROLE = (acct = A, partition = 'aws') => `arn:${partition}:iam::${acct}:role/pf-metric-stream`;

/** メトリクス ストリーム: 出力形式、ARN の帰属、フィルター、追加統計。 */
function* streamGens(base: P): Gen {
  for (const k of Object.keys(base)) yield ['omission', (p) => { delete p[k]; }];
  for (const v of [...NAMES(255), 'a b', 'a/b', 'a.b-c_d']) yield ['stream-name', (p) => { p.Name = v; }];
  for (const v of ['json', 'opentelemetry0.7', 'opentelemetry1.0', 'JSON', 'opentelemetry', 'bogus', '']) yield ['output-format', (p) => { p.OutputFormat = v; }];
  for (const v of [FH(), FH('999988887777'), FH(A, 'eu-west-1'), FH(A, R, 'aws-cn'), `arn:aws:kinesis:${R}:${A}:stream/pf`, 'not-an-arn', '']) {
    yield ['firehose-arn', (p) => { p.FirehoseArn = v; }];
  }
  for (const v of [ROLE(), ROLE('999988887777'), ROLE(A, 'aws-cn'), `arn:aws:iam::${A}:user/pf`, 'not-an-arn', '']) yield ['role-arn', (p) => { p.RoleArn = v; }];
  for (const v of [true, false]) yield ['linked-accounts', (p) => { p.IncludeLinkedAccountsMetrics = v; }];
  for (const n of [1, 2, 50, 51]) yield ['tags', (p) => { p.Tags = Array.from({ length: n }, (_, i) => ({ Key: `k${i}`, Value: 'v' })); }];
  const filters = [[], [{ Namespace: 'AWS/EC2' }], [{ Namespace: 'AWS/EC2', MetricNames: ['CPUUtilization'] }], [{ Namespace: 'AWS/EC2', MetricNames: [] }],
    [{ Namespace: '' }], [{ Namespace: ':bad' }], [{ Namespace: 'AWS/EC2' }, { Namespace: 'AWS/EC2' }],
    Array.from({ length: 1000 }, (_, i) => ({ Namespace: `NS${i}` })), Array.from({ length: 1001 }, (_, i) => ({ Namespace: `NS${i}` }))];
  for (const key of ['IncludeFilters', 'ExcludeFilters']) {
    for (const f of filters) yield ['filters', (p) => { p[key] = clone(f); delete p[key === 'IncludeFilters' ? 'ExcludeFilters' : 'IncludeFilters']; }];
  }
  yield ['filters-exclusive', (p) => { p.IncludeFilters = [{ Namespace: 'AWS/EC2' }]; p.ExcludeFilters = [{ Namespace: 'AWS/Lambda' }]; }];
  yield ['filters-exclusive', (p) => { p.IncludeFilters = []; p.ExcludeFilters = []; }];
  const sc = (stats: string[], metrics: any[] = [{ Namespace: 'AWS/EC2', MetricName: 'CPUUtilization' }]) => [{ AdditionalStatistics: stats, IncludeMetrics: metrics }];
  for (const fmt of ['json', 'opentelemetry0.7', 'opentelemetry1.0']) {
    for (const s of ['p99', 'p0', 'p100', 'p101', 'p99.9', 'P99', 'tm99', 'TM(10%:90%)', 'tc99', 'ts99', 'wm99', 'IQM', 'PR(10:90)', 'TS(10%:90%)', 'Average', '']) {
      yield ['additional-statistic', (p) => { p.OutputFormat = fmt; p.StatisticsConfigurations = sc([s]); }];
    }
  }
  yield ['statistics-config', (p) => { p.StatisticsConfigurations = sc([]); }];
  yield ['statistics-config', (p) => { p.StatisticsConfigurations = sc(['p99'], []); }];
  yield ['statistics-config', (p) => { p.StatisticsConfigurations = sc(['p99', 'p99']); }];
  yield ['statistics-config', (p) => { p.StatisticsConfigurations = sc(Array.from({ length: 20 }, (_, i) => `p${i + 1}`)); }];
  yield ['statistics-config', (p) => { p.StatisticsConfigurations = sc(Array.from({ length: 21 }, (_, i) => `p${i + 1}`)); }];
  yield ['statistics-config', (p) => { p.StatisticsConfigurations = sc(['p99'], [{ Namespace: 'AWS/EC2', MetricName: '' }]); }];
  yield ['statistics-config', (p) => { p.StatisticsConfigurations = sc(['p99'], [{ Namespace: '', MetricName: 'CPUUtilization' }]); }];
  yield ['statistics-config', (p) => { p.StatisticsConfigurations = [...sc(['p99']), ...sc(['p90'])]; }];
  yield ['statistics-config', (p) => { p.StatisticsConfigurations = []; }];
}

function* allMutants(pass: any): Iterable<Mutant> {
  for (const id of idsOf(pass)) {
    const type = pass.Resources[id].Type;
    const props = pass.Resources[id].Properties ?? {};
    const gens = type === DASHBOARD ? dashboardGens(props) : type === ANOMALY ? anomalyGens(props) : type === INSIGHT ? insightGens(props) : streamGens(props);
    for (const [kind, f] of gens) yield [kind, withProps(pass, id, f)];
  }
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, CloudWatchClient>();
function cw(conn: EmulatorConnection): CloudWatchClient {
  let c = clients.get(conn);
  if (!c) {
    c = new CloudWatchClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

/** 異常検出器を消すための識別子（Describe の 1 件から）。 */
function detectorKey(d: Record<string, any>): Record<string, any> {
  if (d.MetricMathAnomalyDetector) return { MetricMathAnomalyDetector: d.MetricMathAnomalyDetector };
  if (d.SingleMetricAnomalyDetector) return { SingleMetricAnomalyDetector: d.SingleMetricAnomalyDetector };
  return { Namespace: d.Namespace, MetricName: d.MetricName, Dimensions: d.Dimensions, Stat: d.Stat };
}

/** 既定では単一メトリクスの検出器しか返らないので、両方の種類を頼む。 */
async function allDetectors(client: CloudWatchClient): Promise<Record<string, any>[]> {
  const out: Record<string, any>[] = [];
  let token: string | undefined;
  do {
    const r = await client.send(new DescribeAnomalyDetectorsCommand({ NextToken: token, AnomalyDetectorTypes: ['SINGLE_METRIC', 'METRIC_MATH'] }));
    out.push(...(r.AnomalyDetectors ?? []));
    token = r.NextToken;
  } while (token);
  return out;
}

async function put(client: CloudWatchClient, c: MiscCall): Promise<void> {
  if (c.api === 'PutDashboard') await client.send(new PutDashboardCommand(c.input as any));
  else if (c.api === 'PutAnomalyDetector') await client.send(new PutAnomalyDetectorCommand(c.input as any));
  else if (c.api === 'PutInsightRule') await client.send(new PutInsightRuleCommand(c.input as any));
  else await client.send(new PutMetricStreamCommand(c.input as any));
}

/** 往復の比較（1 呼び出し分）。不一致の文を返す。 */
async function readBack(client: CloudWatchClient, c: MiscCall, detectors: Record<string, any>[]): Promise<string[]> {
  const out: string[] = [];
  const at = (ms: string[]) => ms.map((m) => `${c.logicalId}.${m}`);
  let arn: string | undefined;
  if (c.api === 'PutDashboard') {
    const got = await client.send(new GetDashboardCommand({ DashboardName: c.input.DashboardName }));
    if (!sameJsonText(c.input.DashboardBody, got.DashboardBody)) out.push(`${c.logicalId}.DashboardBody: returned ${JSON.stringify(got.DashboardBody).slice(0, 120)}`);
    arn = got.DashboardArn ?? dashboardArn(c.input.DashboardName);
  } else if (c.api === 'PutInsightRule') {
    const got = await client.send(new DescribeInsightRulesCommand({}));
    const rule = (got.InsightRules ?? []).find((r) => r.Name === c.input.RuleName);
    if (!rule) return [`${c.logicalId}: DescribeInsightRules does not list ${c.input.RuleName}`];
    out.push(...at(subsetMismatches(canonicalJson(roundTripView(c)), canonicalJson(rule))));
    if (!sameJsonText(c.input.RuleDefinition, rule.Definition)) out.push(`${c.logicalId}.RuleDefinition: returned ${JSON.stringify(rule.Definition).slice(0, 120)}`);
    arn = insightRuleArn(c.input.RuleName);
  } else if (c.api === 'PutMetricStream') {
    const got = await client.send(new GetMetricStreamCommand({ Name: c.input.Name }));
    out.push(...at(subsetMismatches(canonicalJson(roundTripView(c)), canonicalJson({ ...got, $metadata: undefined }))));
    arn = got.Arn ?? metricStreamArn(c.input.Name);
  } else {
    const want = canonicalJson(roundTripView(c));
    const hit = detectors.find((d) => subsetMismatches(want, canonicalJson(d)).length === 0);
    if (!hit) {
      const closest = detectors.map((d) => subsetMismatches(want, canonicalJson(d))).sort((a, b) => a.length - b.length)[0];
      out.push(...at(closest ?? ['DescribeAnomalyDetectors returned no detector']));
    }
  }
  if (c.input.Tags !== undefined && arn) {
    const tags = await client.send(new ListTagsForResourceCommand({ ResourceARN: arn }));
    const sort = (ts: any[]) => [...ts].sort((a, b) => String(a.Key).localeCompare(String(b.Key)));
    out.push(...subsetMismatches(canonicalJson(sort(c.input.Tags)), canonicalJson(sort(tags.Tags ?? []))).map((m) => `${c.logicalId}.Tags${m}`));
  }
  return out;
}

async function cleanup(client: CloudWatchClient, calls: MiscCall[]): Promise<void> {
  const ignore = () => undefined;
  const dashboards = calls.filter((c) => c.api === 'PutDashboard').map((c) => c.input.DashboardName).filter((n) => typeof n === 'string' && n);
  if (dashboards.length) await client.send(new DeleteDashboardsCommand({ DashboardNames: dashboards })).catch(ignore);
  const rules = calls.filter((c) => c.api === 'PutInsightRule').map((c) => c.input.RuleName).filter((n) => typeof n === 'string' && n);
  if (rules.length) await client.send(new DeleteInsightRulesCommand({ RuleNames: rules })).catch(ignore);
  for (const c of calls) if (c.api === 'PutMetricStream' && c.input.Name) await client.send(new DeleteMetricStreamCommand({ Name: c.input.Name })).catch(ignore);
  if (calls.some((c) => c.api === 'PutAnomalyDetector')) {
    for (const d of await allDetectors(client).catch(() => [])) await client.send(new DeleteAnomalyDetectorCommand(detectorKey(d) as any)).catch(ignore);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let calls: MiscCall[];
  try {
    calls = toCalls(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = cw(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  try {
    for (const c of calls) {
      try {
        await put(client, c);
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail('put', e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${c.logicalId}: ${se.message}` };
      }
    }
    const mismatches: string[] = [];
    try {
      const detectors = calls.some((c) => c.api === 'PutAnomalyDetector') ? await allDetectors(client) : [];
      for (const c of calls) mismatches.push(...await readBack(client, c, detectors));
    } catch (e) {
      return fail('get', e);
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    await cleanup(client, calls);
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const RULES_DIR = path.join(__dirname, '..', '..', 'rules', 'cloudwatch');
const targets = new Map<string, boolean>();
/** rules/cloudwatch/ のルールのうち、meta.yaml#resourceTypes にこの 4 タイプのどれかを持つもの。 */
export function isTargetRule(id: string): boolean {
  let hit = targets.get(id);
  if (hit === undefined) {
    const file = path.join(RULES_DIR, id, 'meta.yaml');
    const types: unknown = fs.existsSync(file) ? YAML.parse(fs.readFileSync(file, 'utf8'))?.resourceTypes : undefined;
    hit = Array.isArray(types) && types.some((t) => TYPES.includes(t));
    targets.set(id, hit);
  }
  return hit;
}

export const cloudwatchMisc: ApiFamily = {
  name: 'cloudwatch-misc',
  resourceTypes: TYPES,
  selectRules: (ids) => ids.filter(isTargetRule).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput: (template) => toCalls(template),
  canonical: (apiInput) => canonicalJson(apiInput),
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    yield* allMutants(pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const ids = Object.keys(template?.Resources ?? {});
    if (ids.length > 1) {
      for (const id of ids) { const t = clone(template); delete t.Resources[id]; yield [`remove ${id}`, t]; }
    }
    for (const id of idsOf(template)) {
      const props = template.Resources[id].Properties ?? {};
      for (const k of Object.keys(props)) {
        yield [`remove ${id}.${k}`, withProps(template, id, (p) => { delete p[k]; })];
        const v = props[k];
        if (Array.isArray(v) && v.length > 1) {
          for (let i = 0; i < v.length; i++) yield [`remove ${id}.${k}[${i}]`, withProps(template, id, (p) => { p[k].splice(i, 1); })];
        }
        // JSON 文字列の本文は、トップレベルの項目とウィジェットを 1 つずつ外す
        const b = (k === 'DashboardBody' || k === 'RuleBody') ? parsed(v) : undefined;
        if (!isObj(b)) continue;
        for (const bk of Object.keys(b)) {
          yield [`remove ${id}.${k}.${bk}`, withProps(template, id, (p) => { const x = parsed(p[k]); delete x[bk]; p[k] = JSON.stringify(x); })];
        }
        if (Array.isArray(b.widgets) && b.widgets.length > 1) {
          for (let i = 0; i < b.widgets.length; i++) {
            yield [`remove ${id}.${k}.widgets[${i}]`, withProps(template, id, (p) => { const x = parsed(p[k]); x.widgets.splice(i, 1); p[k] = JSON.stringify(x); })];
          }
        }
      }
    }
  },
  focus: (template) => Object.fromEntries(idsOf(template).map((id) => [id, template.Resources[id].Properties])),
};
