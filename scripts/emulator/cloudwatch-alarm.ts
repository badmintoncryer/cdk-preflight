/**
 * emulator-sweep の CloudWatch アラーム ファミリー
 * （AWS::CloudWatch::Alarm -> PutMetricAlarm、AWS::CloudWatch::CompositeAlarm -> PutCompositeAlarm、往復は DescribeAlarms）。
 *
 * CloudFormation のプロパティ名は API の入力名とほぼ同じなので、マッパーは「知っている項目だけを通す」検査と、
 * テンプレートの組み込み関数の解決が仕事になる:
 *   - 知らない項目（Arn は読み取り専用属性なので書けばエラー）は MapperError。黙って捨てない。
 *   - 整数・小数・真偽値の項目に数値の文字列 / "true" "false" が書かれていれば、CloudFormation と同じく型を直して送る。
 *   - Ref: テンプレート内のアラーム -> そのアラーム名、AWS::EC2::Instance -> 固定のダミー ID（PLACEHOLDER_INSTANCE_ID。
 *     CloudWatch はインスタンスの実在を見ない）、AWS::Region / AWS::AccountId / AWS::Partition -> エミュレータの値。
 *   - Fn::GetAtt [<アラーム>, Arn] -> アラームの ARN。Fn::Sub は ${AWS::...}、${Logical}、${Logical.Arn} を置き換える。
 *   - それ以外の組み込み関数・リソースタイプは MapperError。
 * AlarmName が無いアラームには `cdkpf-<LogicalId>` を付ける（CloudFormation は `<stack>-<LogicalId>-<乱数>` を付ける。
 * 名前の形を判定するルールは無いので、決定的な名前にして変異体の重複排除を効かせる）。
 *
 * 1 テンプレートに複数のアラームがあれば、メトリクス アラームをテンプレート順に、続いて複合アラームを
 * 依存順（DependsOn・Ref・GetAtt・Fn::Sub の参照）に作る。どれか 1 つでも拒否されればテンプレートとして拒否。
 * 作ったアラームは最後に全部消す（固定名のテンプレートが次の呼び出しとぶつからないように）。
 */
import * as fs from 'fs';
import * as path from 'path';
// scripts/ は開発時だけ走る（client-cloudwatch は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CloudWatchClient,
  DeleteAlarmsCommand,
  DescribeAlarmsCommand,
  ListTagsForResourceCommand,
  PutCompositeAlarmCommand,
  PutMetricAlarmCommand,
} from '@aws-sdk/client-cloudwatch';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as YAML from 'yaml';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

export const METRIC = 'AWS::CloudWatch::Alarm';
export const COMPOSITE = 'AWS::CloudWatch::CompositeAlarm';
const INSTANCE = 'AWS::EC2::Instance';
/** エミュレータのアカウント（ARN に現れる値。実測 1.0.1111）。 */
export const EMULATOR_ACCOUNT = '000000000000';
export const EMULATOR_REGION = 'us-east-1';
export const PLACEHOLDER_INSTANCE_ID = 'i-0123456789abcdef0';

// ---------------------------------------------------------------- mapper

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

/** テンプレート内のアラーム（論理 ID -> 種類と名前）。組み込み関数の解決に使う。 */
interface Ctx {
  readonly alarms: Record<string, { type: string; name: string }>;
  readonly instances: Set<string>;
}

export const alarmArn = (name: string) => `arn:aws:cloudwatch:${EMULATOR_REGION}:${EMULATOR_ACCOUNT}:alarm:${name}`;

const PSEUDO: Record<string, string> = {
  'AWS::Region': EMULATOR_REGION,
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
};

function ref(ctx: Ctx, target: unknown, where: string): string {
  if (typeof target !== 'string') throw new MapperError(`${where}: Ref target is not a string`);
  if (target in PSEUDO) return PSEUDO[target];
  if (ctx.alarms[target]) return ctx.alarms[target].name;
  if (ctx.instances.has(target)) return PLACEHOLDER_INSTANCE_ID;
  throw new MapperError(`${where}: unsupported Ref ${target}`);
}

function getAtt(ctx: Ctx, id: unknown, attr: unknown, where: string): string {
  if (typeof id === 'string' && ctx.alarms[id] && attr === 'Arn') return alarmArn(ctx.alarms[id].name);
  throw new MapperError(`${where}: unsupported Fn::GetAtt ${JSON.stringify([id, attr])}`);
}

/** 文字列の葉。リテラル、または解決できる Ref / Fn::GetAtt / Fn::Sub。 */
function str(ctx: Ctx, v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (isObj(v) && Object.keys(v).length === 1) {
    if ('Ref' in v) return ref(ctx, v.Ref, where);
    if ('Fn::GetAtt' in v) {
      const a = v['Fn::GetAtt'];
      const [id, attr] = typeof a === 'string' ? a.split('.') : Array.isArray(a) ? a : [undefined, undefined];
      return getAtt(ctx, id, attr, where);
    }
    if ('Fn::Sub' in v) {
      const s = v['Fn::Sub'];
      if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Sub with a variable map is not supported`);
      return s.replace(/\$\{([^}!]+)\}/g, (_m, name: string) => {
        const [id, attr] = name.split('.');
        return attr === undefined ? ref(ctx, id, where) : getAtt(ctx, id, attr, where);
      });
    }
  }
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

/** 数値の項目。CloudFormation は数値の文字列を受け付けて数にする。 */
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

function list<T>(v: unknown, where: string, each: (x: unknown, w: string) => T): T[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((x, i) => each(x, `${where}[${i}]`));
}

type Field = (ctx: Ctx, v: unknown, where: string) => unknown;
const S: Field = (ctx, v, w) => str(ctx, v, w);
const I: Field = (_c, v, w) => num(v, w, true);
const D: Field = (_c, v, w) => num(v, w, false);
const B: Field = (_c, v, w) => bool(v, w);
const SL: Field = (ctx, v, w) => list(v, w, (x, ww) => str(ctx, x, ww));
const obj = (fields: Record<string, Field>): Field => (ctx, v, where) => {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  only(v, Object.keys(fields), where);
  const out: Record<string, unknown> = {};
  for (const [k, f] of Object.entries(fields)) if (v[k] !== undefined) out[k] = f(ctx, v[k], `${where}.${k}`);
  return out;
};
const OL = (fields: Record<string, Field>): Field => (ctx, v, w) => list(v, w, (x, ww) => obj(fields)(ctx, x, ww));

const DIMENSION = { Name: S, Value: S };
const TAG = { Key: S, Value: S };
const ACTION_CONFIGURATION = obj({ AlarmTagsPropagation: obj({ Enabled: B, IncludedTagKeys: SL, ExcludedTagKeys: SL }) });

const METRIC_FIELDS: Record<string, Field> = {
  ActionConfiguration: ACTION_CONFIGURATION,
  ActionsEnabled: B,
  AlarmActions: SL,
  AlarmDescription: S,
  AlarmName: S,
  ComparisonOperator: S,
  DatapointsToAlarm: I,
  Dimensions: OL(DIMENSION),
  EvaluateLowSampleCountPercentile: S,
  EvaluationCriteria: obj({ PromQLCriteria: obj({ PendingPeriod: I, Query: S, RecoveryPeriod: I }) }),
  EvaluationInterval: I,
  EvaluationPeriods: I,
  EvaluationWindow: obj({ SlidingWindow: obj({}), WallClockWindow: obj({ Timezone: S }) }),
  ExtendedStatistic: S,
  InsufficientDataActions: SL,
  MetricName: S,
  Metrics: OL({
    AccountId: S,
    Expression: S,
    Id: S,
    Label: S,
    MetricStat: obj({
      Metric: obj({ Dimensions: OL(DIMENSION), MetricName: S, Namespace: S }),
      Period: I,
      Stat: S,
      Unit: S,
    }),
    Period: I,
    ReturnData: B,
  }),
  Namespace: S,
  OKActions: SL,
  Period: I,
  Statistic: S,
  Tags: OL(TAG),
  Threshold: D,
  ThresholdMetricId: S,
  TreatMissingData: S,
  Unit: S,
  WarmUpConfiguration: obj({ OnlyStartEvaluatingAfterWarmUpPeriodEnds: B, WarmUpPeriodDurationInMinutes: I }),
};

const COMPOSITE_FIELDS: Record<string, Field> = {
  ActionConfiguration: ACTION_CONFIGURATION,
  ActionsEnabled: B,
  ActionsSuppressor: S,
  ActionsSuppressorExtensionPeriod: I,
  ActionsSuppressorWaitPeriod: I,
  AlarmActions: SL,
  AlarmDescription: S,
  AlarmName: S,
  AlarmRule: S,
  InsufficientDataActions: SL,
  OKActions: SL,
  Tags: OL(TAG),
};

export interface AlarmCall {
  readonly logicalId: string;
  readonly api: 'PutMetricAlarm' | 'PutCompositeAlarm';
  readonly input: Record<string, any>;
}

/** 参照している論理 ID（DependsOn と組み込み関数の中）。 */
function referencedIds(res: any): Set<string> {
  const out = new Set<string>();
  const dep = res?.DependsOn;
  for (const d of Array.isArray(dep) ? dep : dep === undefined ? [] : [dep]) if (typeof d === 'string') out.add(d);
  const visit = (v: unknown): void => {
    if (Array.isArray(v)) { v.forEach(visit); return; }
    if (!isObj(v)) return;
    if (typeof v.Ref === 'string') out.add(v.Ref);
    const ga = v['Fn::GetAtt'];
    if (Array.isArray(ga) && typeof ga[0] === 'string') out.add(ga[0]);
    if (typeof ga === 'string') out.add(ga.split('.')[0]);
    if (typeof v['Fn::Sub'] === 'string') for (const m of v['Fn::Sub'].matchAll(/\$\{([^}.!]+)/g)) out.add(m[1]);
    Object.values(v).forEach(visit);
  };
  visit(res?.Properties);
  return out;
}

/** テンプレート -> API 呼び出しの列（作る順）。 */
export function toCalls(template: any): AlarmCall[] {
  const resources = template?.Resources;
  if (!isObj(resources)) throw new MapperError('template has no Resources');
  const ctx: Ctx = { alarms: {}, instances: new Set() };
  const metric: string[] = [];
  const composite: string[] = [];
  for (const [id, res] of Object.entries<any>(resources)) {
    const type = String(res?.Type ?? '');
    if (type === INSTANCE) { ctx.instances.add(id); continue; }
    if (type !== METRIC && type !== COMPOSITE) throw new MapperError(`${id}: unsupported resource type ${type}`);
    if (res.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const props = res.Properties ?? {};
    if (!isObj(props)) throw new MapperError(`${id}.Properties: not an object`);
    // 名前は組み込み関数を解決する前に要る。リテラルだけを受ける（Ref で名前を作るテンプレートは対象ルールに無い）
    if (props.AlarmName !== undefined && typeof props.AlarmName !== 'string') throw new MapperError(`${id}.AlarmName: not a string literal`);
    ctx.alarms[id] = { type, name: props.AlarmName ?? `cdkpf-${id}` };
    (type === METRIC ? metric : composite).push(id);
  }
  if (!metric.length && !composite.length) throw new MapperError('no CloudWatch alarm in the template');
  // 複合アラームは依存順（参照先の複合アラームを先に）。循環はテンプレート順のまま。
  const ordered: string[] = [];
  const visiting = new Set<string>();
  const place = (id: string) => {
    if (ordered.includes(id) || visiting.has(id)) return;
    visiting.add(id);
    for (const d of referencedIds(resources[id])) if (composite.includes(d)) place(d);
    ordered.push(id);
  };
  composite.forEach(place);
  const calls: AlarmCall[] = [...metric, ...ordered].map((id) => {
    const type = ctx.alarms[id].type;
    const fields = type === METRIC ? METRIC_FIELDS : COMPOSITE_FIELDS;
    const input = obj(fields)(ctx, resources[id].Properties ?? {}, id) as Record<string, any>;
    input.AlarmName = ctx.alarms[id].name;
    return { logicalId: id, api: type === METRIC ? 'PutMetricAlarm' : 'PutCompositeAlarm', input };
  });
  // 複合アラームが名前で参照する、テンプレートの外のアラーム（アカウントの状態）を先に作っておく
  const own = new Set(Object.values(ctx.alarms).map((a) => a.name));
  const external = new Set<string>();
  for (const c of calls) {
    if (c.api !== 'PutCompositeAlarm') continue;
    const refs = [...ruleAlarmNames(String(c.input.AlarmRule ?? ''))];
    if (typeof c.input.ActionsSuppressor === 'string') refs.push(c.input.ActionsSuppressor);
    for (const r of refs) {
      const n = alarmNameOf(r);
      if (n && !own.has(n)) external.add(n);
    }
  }
  const pre: AlarmCall[] = [...external].sort().map((n) => ({ logicalId: `(existing ${n})`, api: 'PutMetricAlarm', input: placeholderAlarm(n) }));
  return [...pre, ...calls];
}

/**
 * AlarmRule の中で名前（または ARN）で参照されているアラーム: ALARM(x) / OK(x) / INSUFFICIENT_DATA(x)（x は "..."、'...'、裸）と
 * AT_LEAST(n, STATE, (x, y, ...)) のリスト。文法の検査はしない（壊れた規則はそのまま送ってエミュレータに判定させる）。
 */
export function ruleAlarmNames(rule: string): Set<string> {
  const out = new Set<string>();
  const unquote = (x: string) => x.trim().replace(/^"(.*)"$/s, '$1').replace(/^'(.*)'$/s, '$1');
  for (const m of rule.matchAll(/\b(?:ALARM|OK|INSUFFICIENT_DATA)\(\s*("[^"]*"|'[^']*'|[^()\s,]+)\s*\)/g)) out.add(unquote(m[1]));
  for (const m of rule.matchAll(/\bAT_LEAST\([^,()]*,[^,()]*,\s*\(([^()]*)\)\s*\)/g)) {
    for (const x of m[1].split(',')) if (x.trim()) out.add(unquote(x));
  }
  out.delete('');
  return out;
}

/** 名前か、エミュレータのアカウント・リージョンのアラーム ARN なら名前。それ以外（別アカウント、SNS など）は undefined。 */
export function alarmNameOf(ref: string): string | undefined {
  if (!ref.startsWith('arn:')) return /^[^\s:]+$/.test(ref) ? ref : undefined;
  const prefix = `arn:aws:cloudwatch:${EMULATOR_REGION}:${EMULATOR_ACCOUNT}:alarm:`;
  return ref.startsWith(prefix) && ref.length > prefix.length ? ref.slice(prefix.length) : undefined;
}

export const placeholderAlarm = (name: string): Record<string, any> => ({
  AlarmName: name, ComparisonOperator: 'GreaterThanThreshold', EvaluationPeriods: 1, MetricName: 'CPUUtilization',
  Namespace: 'AWS/EC2', Statistic: 'Average', Period: 60, Threshold: 1,
});

/**
 * 往復比較用の見え方。DescribeAlarms はタグを返さない（ListTagsForResource で別に比べる）ので Tags を外す。
 * 送る入力は変えない。
 */
export function roundTripView(input: Record<string, any>): Record<string, any> {
  const v = clone(input);
  delete v.Tags;
  return v;
}

// ---------------------------------------------------------------- template helpers

const alarmIds = (template: any, types = [METRIC, COMPOSITE]): string[] =>
  Object.entries<any>(template?.Resources ?? {}).filter(([, r]) => types.includes(r?.Type)).map(([id]) => id);

/** 論理 ID のアラームの Properties を f で書き換えた複製。 */
function withProps(template: any, id: string, f: (p: Record<string, any>) => void): any {
  const t = clone(template);
  t.Resources[id].Properties ??= {};
  f(t.Resources[id].Properties);
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Gen = Iterable<readonly [string, (p: P) => void]>;

const A = EMULATOR_ACCOUNT;
const R = EMULATOR_REGION;
const SNS = (n = 'pf-topic') => `arn:aws:sns:${R}:${A}:${n}`;
/** アクションの代表: 対応する各ベンダー、別リージョンの EC2、不正な形。 */
const ACTIONS: string[] = [
  SNS(), `arn:aws:automate:${R}:ec2:stop`, `arn:aws:automate:${R}:ec2:terminate`, `arn:aws:automate:${R}:ec2:reboot`,
  `arn:aws:automate:${R}:ec2:recover`, 'arn:aws:automate:eu-west-1:ec2:stop', `arn:aws:swf:${R}:${A}:action/actions/AWS_EC2.InstanceId.Stop/1.0`,
  `arn:aws:autoscaling:${R}:${A}:scalingPolicy:11111111-2222-3333-4444-555555555555:autoScalingGroupName/pf-asg:policyName/pf-policy`,
  `arn:aws:ssm:${R}:${A}:opsitem:3`, `arn:aws:ssm:${R}:${A}:opsitem:3#CATEGORY=Availability`,
  `arn:aws:ssm-incidents::${A}:responseplan/pf-plan`, `arn:aws:lambda:${R}:${A}:function:pf-fn`,
  `arn:aws:lambda:eu-west-1:${A}:function:pf-fn`, 'arn:aws:s3:::pf-bucket', `arn:aws:sqs:${R}:${A}:pf-queue`, 'not-an-arn', '',
];
const PERIODS = [0, 1, 9, 10, 11, 20, 25, 30, 45, 59, 60, 61, 90, 120, 3600, 86400, 86401, 604800];
const EVAL_PERIODS = [0, 1, 2, 5, 168, 169, 1440, 1441, 10080, 10081, 100000];
const STATS = ['SampleCount', 'Average', 'Sum', 'Minimum', 'Maximum', 'average', 'Avg', 'p90', ''];
const EXT_STATS = ['p0', 'p0.0', 'p50', 'p99.9', 'p99.99', 'p99.999', 'p100', 'p100.0', 'p100.01', 'p101', 'p-1', 'P90', 'tm90', 'tm99.9',
  'TM(10%:90%)', 'tm(10%:90%)', 'TM(:90%)', 'TM(10:90)', 'wm99', 'tc90', 'ts90', 'IQM', 'PR(10:90)', 'Average', 'p', ''];
const METRIC_STATS = ['Average', 'Sum', 'SampleCount', 'Minimum', 'Maximum', 'Avg', 'average', 'p0', 'p99', 'p100', 'p101', 'p99.99',
  'tm90', 'TM(10%:90%)', 'IQM', 'PR(10:90)', 'wm99', ''];
const OPERATORS = ['GreaterThanOrEqualToThreshold', 'GreaterThanThreshold', 'LessThanThreshold', 'LessThanOrEqualToThreshold',
  'LessThanLowerOrGreaterThanUpperThreshold', 'LessThanLowerThreshold', 'GreaterThanUpperThreshold', 'GreaterThan', ''];
const TREAT_MISSING = ['breaching', 'notBreaching', 'ignore', 'missing', 'Ignore', ''];
const LOW_SAMPLE = ['evaluate', 'ignore', 'Ignore', 'other', ''];
const UNITS = ['Percent', 'Count', 'Seconds', 'None', 'Bogus', ''];
const NAMESPACES = ['AWS/EC2', 'MyApp', 'テスト', 'a b', 'a:b', '', ':x', 'x'.repeat(255), 'x'.repeat(256)];
const NAMES = (n: number) => ['', 'x'.repeat(n), 'x'.repeat(n + 1), 'テスト'];
const IDS = ['m1', 'M1', '1m', 'm-1', 'm_1', 'mA', '', 'm'.repeat(255), 'm'.repeat(256)];
const EXPRESSIONS = ['m1', 'm1 * 2', 'RATE(m1)', 'METRICS()', 'ANOMALY_DETECTION_BAND(m1, 2)', 'm1 +', 'unknown_id',
  "SEARCH('{AWS/EC2,InstanceId} MetricName=\"CPUUtilization\"', 'Average', 300)",
  'SELECT AVG(CPUUtilization) FROM SCHEMA("AWS/EC2", InstanceId)', 'FILL(m1, 0)', ''];
const ALARM_RULES = (child: string) => [
  'TRUE', 'FALSE', `ALARM(${child})`, `ALARM("${child}")`, `ALARM('${child}')`, `alarm("${child}")`, `NOT ALARM("${child}")`,
  `ALARM("${child}") AND`, `ALARM("${child}") AND OK("${child}")`, `(ALARM("${child}") OR INSUFFICIENT_DATA("${child}"))`,
  `AT_LEAST(1, ALARM, ("${child}"))`, `AT_LEAST(50%, ALARM, ("${child}"))`, `AT_LEAST(2, ALARM, ("${child}"))`,
  `AT_LEAST(0, ALARM, ("${child}"))`, `ALARM("${alarmArn(child)}")`, 'GARBAGE(not a rule', '',
  `ALARM("${child}")${' OR TRUE'.repeat(1300)}`.slice(0, 10240), `ALARM("${child}")${' OR TRUE'.repeat(1300)}`.slice(0, 10241),
];

/** メトリクス アラームの 1 側面の変異。p は Properties の複製を書き換える関数の形で返す。 */
function* metricGens(base: P): Gen {
  for (const k of Object.keys(base)) if (k !== 'AlarmName') yield ['omission', (p) => { delete p[k]; }];
  if ('Period' in base) for (const v of PERIODS) yield ['period', (p) => { p.Period = v; }];
  for (const v of EVAL_PERIODS) yield ['evaluation-periods', (p) => { p.EvaluationPeriods = v; }];
  const ep = typeof base.EvaluationPeriods === 'number' ? base.EvaluationPeriods : 1;
  for (const v of [0, 1, ep - 1, ep, ep + 1]) yield ['datapoints', (p) => { p.DatapointsToAlarm = v; }];
  for (const v of [0, -1, 1e300, 0.5]) yield ['threshold', (p) => { p.Threshold = v; }];
  for (const v of OPERATORS) yield ['operator', (p) => { p.ComparisonOperator = v; }];
  for (const v of TREAT_MISSING) yield ['treat-missing', (p) => { p.TreatMissingData = v; }];
  for (const v of LOW_SAMPLE) yield ['low-sample', (p) => { p.EvaluateLowSampleCountPercentile = v; }];
  for (const v of UNITS) yield ['unit', (p) => { p.Unit = v; }];
  for (const v of NAMES(255)) yield ['name-length', (p) => { p.AlarmName = v; }];
  for (const v of ['', 'x'.repeat(1024), 'x'.repeat(1025)]) yield ['description-length', (p) => { p.AlarmDescription = v; }];
  for (const key of ['AlarmActions', 'OKActions', 'InsufficientDataActions']) {
    for (const a of ACTIONS) yield ['action', (p) => { p[key] = [a]; }];
    for (const n of [0, 5, 6]) yield ['action-count', (p) => { p[key] = Array.from({ length: n }, (_, i) => SNS(`pf-topic-${i}`)); }];
    yield ['action-count', (p) => { p[key] = [SNS(), SNS()]; }];
  }
  yield ['action', (p) => { p.AlarmActions = [`arn:aws:automate:${R}:ec2:stop`, `arn:aws:automate:${R}:ec2:terminate`]; }];
  for (const n of [1, 2, 50, 51]) yield ['tags', (p) => { p.Tags = Array.from({ length: n }, (_, i) => ({ Key: `k${i}`, Value: 'v' })); }];
  yield ['tags', (p) => { p.Tags = [{ Key: 'k', Value: 'a' }, { Key: 'k', Value: 'b' }]; }];
  yield ['tags', (p) => { p.Tags = [{ Key: 'aws:k', Value: 'v' }]; }];
  for (const tp of [{ Enabled: true }, { Enabled: false }, { Enabled: true, IncludedTagKeys: ['a'] }, { Enabled: true, ExcludedTagKeys: ['b'] },
    { Enabled: true, IncludedTagKeys: ['a'], ExcludedTagKeys: ['b'] }, { Enabled: false, IncludedTagKeys: ['a'], ExcludedTagKeys: ['b'] },
    { Enabled: true, IncludedTagKeys: [] }, { Enabled: true, IncludedTagKeys: [], ExcludedTagKeys: [] }, { Enabled: false, IncludedTagKeys: ['a'] }]) {
    yield ['tags-propagation', (p) => { p.ActionConfiguration = { AlarmTagsPropagation: clone(tp) }; }];
  }
  if (!Array.isArray(base.Metrics)) {
    // 単一メトリクスの形
    for (const v of STATS) yield ['statistic', (p) => { delete p.ExtendedStatistic; p.Statistic = v; }];
    for (const v of EXT_STATS) yield ['extended-statistic', (p) => { delete p.Statistic; p.ExtendedStatistic = v; }];
    yield ['statistic-pair', (p) => { p.Statistic = 'Average'; p.ExtendedStatistic = 'p90'; }];
    yield ['statistic-pair', (p) => { delete p.Statistic; delete p.ExtendedStatistic; }];
    for (const v of NAMESPACES) yield ['namespace', (p) => { p.Namespace = v; }];
    for (const v of NAMES(255)) yield ['metric-name', (p) => { p.MetricName = v; }];
    for (const n of [30, 31]) yield ['dimensions', (p) => { p.Dimensions = Array.from({ length: n }, (_, i) => ({ Name: `d${i}`, Value: 'v' })); }];
    for (const d of [{ Name: '', Value: 'v' }, { Name: 'd', Value: '' }, { Name: 'x'.repeat(255), Value: 'v' }, { Name: 'x'.repeat(256), Value: 'v' },
      { Name: 'd', Value: 'x'.repeat(1024) }, { Name: 'd', Value: 'x'.repeat(1025) }, { Name: 'InstanceId', Value: PLACEHOLDER_INSTANCE_ID }]) {
      yield ['dimension-value', (p) => { p.Dimensions = [clone(d)]; }];
    }
    yield ['dimensions', (p) => { p.Dimensions = [{ Name: 'd', Value: 'a' }, { Name: 'd', Value: 'b' }]; }];
    yield ['metrics-and-single', (p) => {
      p.Metrics = [{ Id: 'm1', ReturnData: true, MetricStat: { Metric: { Namespace: 'AWS/EC2', MetricName: 'CPUUtilization' }, Period: 60, Stat: 'Average' } }];
    }];
    yield ['threshold-metric-id', (p) => { p.ThresholdMetricId = 'ad1'; }];
    for (const v of [true, false]) yield ['warm-up', (p) => { p.WarmUpConfiguration = { WarmUpPeriodDurationInMinutes: 10, OnlyStartEvaluatingAfterWarmUpPeriodEnds: v }; }];
    yield ['evaluation-window', (p) => { p.EvaluationWindow = { SlidingWindow: {} }; }];
    yield ['evaluation-window', (p) => { p.EvaluationWindow = { WallClockWindow: { Timezone: 'UTC' } }; }];
    return;
  }
  // Metrics（メトリクス数式）の形
  const ms: any[] = base.Metrics;
  for (const [i, m] of ms.entries()) {
    for (const k of Object.keys(m ?? {})) yield ['omission', (p) => { delete p.Metrics[i][k]; }];
    for (const v of IDS) yield ['metric-id', (p) => { p.Metrics[i].Id = v; }];
    for (const v of [true, false]) yield ['return-data', (p) => { p.Metrics[i].ReturnData = v; }];
    if (isObj(m?.MetricStat)) {
      for (const v of METRIC_STATS) yield ['metric-stat', (p) => { p.Metrics[i].MetricStat.Stat = v; }];
      for (const v of PERIODS) yield ['period', (p) => { p.Metrics[i].MetricStat.Period = v; }];
      for (const v of NAMESPACES) yield ['namespace', (p) => { p.Metrics[i].MetricStat.Metric.Namespace = v; }];
      for (const v of UNITS) yield ['unit', (p) => { p.Metrics[i].MetricStat.Unit = v; }];
      yield ['query-shape', (p) => { p.Metrics[i].Expression = 'm1 * 2'; }];
      yield ['query-shape', (p) => { p.Metrics[i].Period = 60; }];
      for (const n of [30, 31]) yield ['dimensions', (p) => { p.Metrics[i].MetricStat.Metric.Dimensions = Array.from({ length: n }, (_, j) => ({ Name: `d${j}`, Value: 'v' })); }];
    }
    if (typeof m?.Expression === 'string') {
      for (const v of EXPRESSIONS) yield ['expression', (p) => { p.Metrics[i].Expression = v; }];
      for (const v of [10, 45, 60]) yield ['period', (p) => { p.Metrics[i].Period = v; }];
      yield ['query-shape', (p) => { p.Metrics[i].MetricStat = { Metric: { Namespace: 'AWS/EC2', MetricName: 'CPUUtilization' }, Period: 60, Stat: 'Average' }; }];
    }
    yield ['query-shape', (p) => { p.Metrics[i].Label = 'label'; }];
    yield ['query-shape', (p) => { p.Metrics[i].AccountId = '111122223333'; }];
  }
  yield ['duplication', (p) => { p.Metrics.push(clone(p.Metrics[0])); }];
  yield ['return-data', (p) => { for (const m of p.Metrics) m.ReturnData = false; }];
  yield ['return-data', (p) => { for (const m of p.Metrics) m.ReturnData = true; }];
  yield ['return-data', (p) => { for (const m of p.Metrics) delete m.ReturnData; }];
  yield ['metrics-count', (p) => { p.Metrics = []; }];
  for (const n of [10, 11]) {
    yield ['metrics-count', (p) => {
      p.Metrics = Array.from({ length: n }, (_, i) => ({ Id: `m${i}`, ReturnData: i === 0,
        MetricStat: { Metric: { Namespace: 'AWS/EC2', MetricName: 'CPUUtilization' }, Period: 60, Stat: 'Average' } }));
    }];
    yield ['metrics-count', (p) => {
      p.Metrics = [{ Id: 'm0', ReturnData: false, MetricStat: { Metric: { Namespace: 'AWS/EC2', MetricName: 'CPUUtilization' }, Period: 60, Stat: 'Average' } },
        ...Array.from({ length: n }, (_, i) => ({ Id: `e${i}`, ReturnData: i === 0, Expression: 'm0', Period: 60 }))];
    }];
  }
  yield ['metrics-and-single', (p) => { p.MetricName = 'CPUUtilization'; p.Namespace = 'AWS/EC2'; }];
  yield ['metrics-and-single', (p) => { p.Statistic = 'Average'; }];
  yield ['metrics-and-single', (p) => { p.Period = 60; }];
  if (base.ThresholdMetricId === undefined) yield ['threshold-metric-id', (p) => { p.ThresholdMetricId = p.Metrics[0]?.Id; }];
  else {
    for (const v of ['m1', 'ad1', 'nope']) yield ['threshold-metric-id', (p) => { p.ThresholdMetricId = v; }];
    yield ['threshold-metric-id', (p) => { p.Threshold = 1; }];
    yield ['threshold-metric-id', (p) => { p.ComparisonOperator = 'GreaterThanThreshold'; }];
    for (const op of ['LessThanLowerThreshold', 'GreaterThanUpperThreshold']) yield ['threshold-metric-id', (p) => { p.ComparisonOperator = op; }];
  }
}

const SUPPRESSOR_PERIODS = [0, -1, 1, 60, 86400, 2147483647];

/** 複合アラームの 1 側面の変異。child は AlarmRule で参照してよい既存のアラーム名。 */
function* compositeGens(base: P, child: string, suppressorRef: unknown): Gen {
  for (const k of Object.keys(base)) if (k !== 'AlarmName') yield ['omission', (p) => { delete p[k]; }];
  for (const v of ALARM_RULES(child)) yield ['alarm-rule', (p) => { p.AlarmRule = v; }];
  yield ['alarm-rule', (p) => { p.AlarmRule = `ALARM("${p.AlarmName ?? 'cdkpf-x'}")`; }];
  for (const v of NAMES(255)) yield ['name-length', (p) => { p.AlarmName = v; }];
  for (const v of ['', 'x'.repeat(1024), 'x'.repeat(1025)]) yield ['description-length', (p) => { p.AlarmDescription = v; }];
  for (const key of ['AlarmActions', 'OKActions', 'InsufficientDataActions']) {
    for (const a of ACTIONS) yield ['action', (p) => { p[key] = [a]; }];
    for (const n of [5, 6]) yield ['action-count', (p) => { p[key] = Array.from({ length: n }, (_, i) => SNS(`pf-topic-${i}`)); }];
  }
  const suppressors: unknown[] = [suppressorRef, child, alarmArn(child), SNS(), 'arn:aws:cloudwatch:us-east-1:123456789012:alarm:x', ''];
  for (const s of suppressors) {
    for (const [w, e] of [[60, 60], [undefined, 60], [60, undefined], [undefined, undefined]] as const) {
      yield ['suppressor', (p) => {
        if (s === undefined) delete p.ActionsSuppressor; else p.ActionsSuppressor = clone(s);
        if (w === undefined) delete p.ActionsSuppressorWaitPeriod; else p.ActionsSuppressorWaitPeriod = w;
        if (e === undefined) delete p.ActionsSuppressorExtensionPeriod; else p.ActionsSuppressorExtensionPeriod = e;
      }];
    }
  }
  for (const v of SUPPRESSOR_PERIODS) {
    yield ['suppressor-period', (p) => { p.ActionsSuppressor = clone(suppressorRef ?? child); p.ActionsSuppressorWaitPeriod = v; p.ActionsSuppressorExtensionPeriod = 60; }];
    yield ['suppressor-period', (p) => { p.ActionsSuppressor = clone(suppressorRef ?? child); p.ActionsSuppressorWaitPeriod = 60; p.ActionsSuppressorExtensionPeriod = v; }];
  }
  yield ['suppressor', (p) => { delete p.ActionsSuppressor; p.ActionsSuppressorWaitPeriod = 60; p.ActionsSuppressorExtensionPeriod = 60; }];
  yield ['suppressor', (p) => { p.ActionsSuppressor = p.AlarmName ?? 'cdkpf-x'; p.ActionsSuppressorWaitPeriod = 60; p.ActionsSuppressorExtensionPeriod = 60; }];
  for (const n of [1, 50, 51]) yield ['tags', (p) => { p.Tags = Array.from({ length: n }, (_, i) => ({ Key: `k${i}`, Value: 'v' })); }];
  for (const tp of [{ Enabled: true }, { Enabled: true, IncludedTagKeys: ['a'], ExcludedTagKeys: ['b'] }]) {
    yield ['tags-propagation', (p) => { p.ActionConfiguration = { AlarmTagsPropagation: clone(tp) }; }];
  }
}

/** 子アラームが無い複合アラームのテンプレートに、参照先のメトリクス アラームを足す。 */
const CHILD_ID = 'CdkpfChild';
const CHILD_NAME = 'cdkpf-child';
function withChild(template: any): any {
  const t = clone(template);
  t.Resources[CHILD_ID] = { Type: METRIC, Properties: {
    AlarmName: CHILD_NAME, ComparisonOperator: 'GreaterThanThreshold', EvaluationPeriods: 1, MetricName: 'CPUUtilization',
    Namespace: 'AWS/EC2', Statistic: 'Average', Period: 60, Threshold: 1,
  } };
  return t;
}

function* allMutants(pass: any): Iterable<Mutant> {
  for (const id of alarmIds(pass, [METRIC])) {
    for (const [kind, f] of metricGens(pass.Resources[id].Properties ?? {})) yield [kind, withProps(pass, id, f)];
  }
  const composites = alarmIds(pass, [COMPOSITE]);
  if (!composites.length) return;
  const metrics = alarmIds(pass, [METRIC]);
  const host = metrics.length ? pass : withChild(pass);
  const childId = metrics[0] ?? CHILD_ID;
  const childName = host.Resources[childId].Properties?.AlarmName ?? `cdkpf-${childId}`;
  for (const id of composites) {
    for (const [kind, f] of compositeGens(host.Resources[id].Properties ?? {}, childName, { Ref: childId })) yield [kind, withProps(host, id, f)];
  }
  // 子のアラームを足しただけ（子が無い pass の対照）
  if (!metrics.length) yield ['child-added', host];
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

/** DescribeAlarms の 1 件から、比較に使う形（$metadata、状態、時刻、ARN を除いたもの）を作る。 */
function describedView(a: Record<string, any>): Record<string, any> {
  const { AlarmArn: _a, StateValue: _s, StateReason: _r, StateReasonData: _d, StateUpdatedTimestamp: _t, StateTransitionedTimestamp: _x,
    AlarmConfigurationUpdatedTimestamp: _c, ...rest } = a;
  return rest;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let calls: AlarmCall[];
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
  const names = calls.map((c) => c.input.AlarmName).filter((n) => typeof n === 'string' && n !== '');
  try {
    for (const c of calls) {
      try {
        if (c.api === 'PutMetricAlarm') await client.send(new PutMetricAlarmCommand(c.input as any));
        else await client.send(new PutCompositeAlarmCommand(c.input as any));
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail('put', e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${c.logicalId}: ${se.message}` };
      }
    }
    const mismatches: string[] = [];
    for (const c of calls) {
      let got: any;
      let tags: any;
      try {
        got = await client.send(new DescribeAlarmsCommand({ AlarmNames: [c.input.AlarmName], AlarmTypes: ['MetricAlarm', 'CompositeAlarm'] }));
        if (c.input.Tags !== undefined) tags = await client.send(new ListTagsForResourceCommand({ ResourceARN: alarmArn(c.input.AlarmName) }));
      } catch (e) {
        return fail('get', e);
      }
      const found = [...(got.MetricAlarms ?? []), ...(got.CompositeAlarms ?? [])];
      if (found.length !== 1) { mismatches.push(`${c.logicalId}: DescribeAlarms returned ${found.length} alarms`); continue; }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(c.input)), canonicalJson(describedView(found[0]))).map((m) => `${c.logicalId}.${m}`));
      if (tags) mismatches.push(...subsetMismatches(canonicalJson(c.input.Tags), canonicalJson(tags.Tags ?? [])).map((m) => `${c.logicalId}.Tags${m}`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    // 複合アラームから先に消す（子は参照されている間は消せない）
    for (const n of [...names].reverse()) await client.send(new DeleteAlarmsCommand({ AlarmNames: [n] })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const RULES_DIR = path.join(__dirname, '..', '..', 'rules', 'cloudwatch');
const targets = new Map<string, boolean>();
/** rules/cloudwatch/ のルールのうち、meta.yaml#resourceTypes にアラームか複合アラームを持つもの。 */
export function isTargetRule(id: string): boolean {
  let hit = targets.get(id);
  if (hit === undefined) {
    const file = path.join(RULES_DIR, id, 'meta.yaml');
    const types: unknown = fs.existsSync(file) ? YAML.parse(fs.readFileSync(file, 'utf8'))?.resourceTypes : undefined;
    hit = Array.isArray(types) && types.some((t) => t === METRIC || t === COMPOSITE);
    targets.set(id, hit);
  }
  return hit;
}

export const cloudwatchAlarm: ApiFamily = {
  name: 'cloudwatch-alarm',
  resourceTypes: [METRIC, COMPOSITE, INSTANCE],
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
    for (const id of alarmIds(template)) {
      const props = template.Resources[id].Properties ?? {};
      for (const k of Object.keys(props)) {
        if (k === 'AlarmName') continue;
        yield [`remove ${id}.${k}`, withProps(template, id, (p) => { delete p[k]; })];
        const v = props[k];
        if (Array.isArray(v) && v.length > 1) {
          for (let i = 0; i < v.length; i++) yield [`remove ${id}.${k}[${i}]`, withProps(template, id, (p) => { p[k].splice(i, 1); })];
        }
      }
      if (Array.isArray(props.Metrics)) {
        for (const [i, m] of props.Metrics.entries()) {
          for (const k of Object.keys(isObj(m) ? m : {})) {
            if (k === 'Id') continue;
            yield [`remove ${id}.Metrics[${i}].${k}`, withProps(template, id, (p) => { delete p.Metrics[i][k]; })];
          }
        }
      }
    }
  },
  focus: (template) => Object.fromEntries(alarmIds(template).map((id) => [id, template.Resources[id].Properties])),
};

// テスト用
export const _internal = { withChild, CHILD_NAME };
