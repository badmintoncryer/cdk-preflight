/**
 * emulator-sweep の Amazon Managed Service for Prometheus ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの APS リソースを API で作る:
 *   AWS::APS::Workspace          -> CreateWorkspace（Alias / KmsKeyArn / Tags）、ACTIVE まで待ち、
 *                                   WorkspaceConfiguration は UpdateWorkspaceConfiguration、AlertManagerDefinition は
 *                                   CreateAlertManagerDefinition、LoggingConfiguration は CreateLoggingConfiguration、
 *                                   QueryLoggingConfiguration は CreateQueryLoggingConfiguration（それぞれ状態が落ち着くまで待つ）
 *   AWS::APS::RuleGroupsNamespace -> CreateRuleGroupsNamespace（Data は UTF-8 のバイト列）
 *   AWS::APS::ResourcePolicy      -> PutResourcePolicy
 *   AWS::APS::AnomalyDetector     -> CreateAnomalyDetector
 * ワークスペース -> 名前空間 -> リソースポリシー -> 異常検知の順に作り、Describe* で往復を確かめ、ワークスペースごと消す。
 * 非同期の状態（*_FAILED）は拒否として扱う（CloudFormation のハンドラも状態を待って CREATION_FAILED を失敗にする）。
 * AWS::APS::Scraper（EKS クラスタが要る）は MapperError。
 *
 * マッパーは手書き。CloudFormation の PascalCase を API の camelCase に写し、Key/Value のリスト（Tags、Labels、
 * LimitsPerLabelSets[].LabelSet の Name/Value）は API のマップにする（同じキーが 2 度あると写せないので MapperError）。
 * IgnoreNearExpected / MissingDataAction は API の union（書かれたメンバーだけ送る。空のオブジェクトは空のまま送る）。
 * 知らない項目は MapperError（黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。
 * 空の WorkspaceConfiguration と LogGroupArn の無い LoggingConfiguration はハンドラが API を呼ばないので送らない
 * （どちらも 2026-12-17 us-east-1 の実デプロイで CREATE_COMPLETE）。
 *
 * 組み込み関数: Ref / Fn::GetAtt（Arn / WorkspaceId / PrometheusEndpoint）でテンプレートのワークスペースを指せる。
 * ワークスペースの ARN と ID は作るまで決まらないので、写像では `@@cdkpf-ws:<論理 ID>:<属性>@@` の印にしておき、
 * 呼び出しのときに作ったワークスペースの値で置き換える。Fn::Sub（変数リストなし）は擬似パラメータとこの印だけ解く。
 * テンプレートの外のワークスペースを ARN の直書きで指していれば（アカウントの状態）、最小のワークスペースを先に作り、
 * その ARN の文字列をテンプレートのどこに出てきても作ったものに読み替える。
 *
 * アカウント: テンプレートの自アカウント（${AWS::AccountId} と 123456789012、sweep の preflight が注入するもの）は
 * エミュレータの 000000000000 に読み替える。テンプレートに直書きの 000000000000 は「よそのアカウント」として書かれて
 * いる（pf-aps-ws-am-sns-topic-account の fail）ので、先に 999999999999 に読み替えて区別を保つ。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AmpClient,
  CreateAlertManagerDefinitionCommand, CreateAnomalyDetectorCommand, CreateLoggingConfigurationCommand,
  CreateQueryLoggingConfigurationCommand, CreateRuleGroupsNamespaceCommand, CreateWorkspaceCommand,
  DeleteWorkspaceCommand,
  DescribeAlertManagerDefinitionCommand, DescribeAnomalyDetectorCommand, DescribeLoggingConfigurationCommand,
  DescribeQueryLoggingConfigurationCommand, DescribeResourcePolicyCommand, DescribeRuleGroupsNamespaceCommand,
  DescribeWorkspaceCommand, DescribeWorkspaceConfigurationCommand,
  PutResourcePolicyCommand, UpdateWorkspaceConfigurationCommand,
} from '@aws-sdk/client-amp';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::APS::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
/** テンプレートの自アカウント（sweep の preflight が注入する値）。 */
const TEMPLATE_ACCOUNT = '123456789012';
/** テンプレートに直書きの 000000000000（よそのアカウント）の読み替え先。 */
const FOREIGN_ACCOUNT = '999999999999';

export type Kind = 'workspace' | 'rgn' | 'rp' | 'ad';
const ORDER: readonly Kind[] = ['workspace', 'rgn', 'rp', 'ad'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Workspace`]: 'workspace',
  [`${NS}RuleGroupsNamespace`]: 'rgn',
  [`${NS}ResourcePolicy`]: 'rp',
  [`${NS}AnomalyDetector`]: 'ad',
};
/** CloudFormation が書けるプロパティ（registry schema、読み取り専用を除く）。 */
const CFN_FIELDS: Readonly<Record<Kind, readonly string[]>> = {
  workspace: ['Alias', 'AlertManagerDefinition', 'KmsKeyArn', 'LoggingConfiguration', 'QueryLoggingConfiguration', 'Tags', 'WorkspaceConfiguration'],
  rgn: ['Workspace', 'Name', 'Data', 'Tags'],
  rp: ['WorkspaceArn', 'PolicyDocument'],
  ad: ['Workspace', 'Alias', 'EvaluationIntervalInSeconds', 'MissingDataAction', 'Configuration', 'Labels', 'Tags'],
};

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics and accounts

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

export const wsToken = (id: string, attr: string): string => `@@cdkpf-ws:${id}:${attr}@@`;
const TOKEN_RE = /@@cdkpf-ws:([^:@]+):([A-Za-z]+)@@/g;
const WS_ARN_RE = /^arn:aws:aps:([a-z0-9-]+):(\d{12}):workspace\/([A-Za-z0-9-]+)$/;

/** テンプレートの文字列のアカウントを読み替える（よそ -> 999999999999、自 -> エミュレータ）。 */
export function localizeAccounts(s: string): string {
  return s.split(EMULATOR_ACCOUNT).join(FOREIGN_ACCOUNT).split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);
}

function refValue(resources: Record<string, any>, id: string, attr?: string): string {
  if (attr === undefined && PSEUDO[id] !== undefined) return PSEUDO[id];
  const r = resources[id];
  if (KIND_OF[r?.Type] !== 'workspace') throw new MapperError(`reference to ${id} (${r?.Type ?? 'not in template'}) is not supported`);
  const a = attr ?? 'Arn';
  if (!['Arn', 'WorkspaceId', 'PrometheusEndpoint'].includes(a)) throw new MapperError(`Fn::GetAtt ${id}.${a} is not supported`);
  return wsToken(id, a);
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (typeof v === 'string') return localizeAccounts(v);
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') return refValue(resources, String(v.Ref));
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const a = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(a) ? a : String(a).split('.');
    return refValue(resources, String(id), String(attr));
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    const s = v['Fn::Sub'];
    if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return localizeAccounts(s).replace(/\$\{([^}!]+)\}/g, (_m, name: string) => {
      const [id, attr] = name.split('.');
      return refValue(resources, id, attr);
    });
  }
  if (keys.some((k) => k === 'Ref' || k.startsWith('Fn::'))) throw new MapperError(`${where}: unsupported intrinsic ${keys.join(',')}`);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) out[k] = resolveValue(x, resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- mapper helpers

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

function num(v: unknown, where: string): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function list(v: unknown, where: string): unknown[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v;
}

/** [{K, V}] -> { K: V }。同じキーが 2 度あれば MapperError（マップに写すと片方が消える）。 */
export function kvMap(v: unknown, where: string, keyName = 'Key', valueName = 'Value'): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [i, e] of list(v, where).entries()) {
    const o = obj(e, `${where}[${i}]`);
    only(o, [keyName, valueName], `${where}[${i}]`);
    if (o[keyName] === undefined) throw new MapperError(`${where}[${i}]: no ${keyName}`);
    const k = str(o[keyName], `${where}[${i}].${keyName}`);
    if (k in out) throw new MapperError(`${where}: duplicate ${keyName} ${JSON.stringify(k)} cannot be sent as a map`);
    out[k] = o[valueName] === undefined ? '' : str(o[valueName], `${where}[${i}].${valueName}`);
  }
  return out;
}

/** ワークスペースを指す値（印か ARN の直書き）-> ID の印 / 直書きの ID。 */
function workspaceIdOf(v: unknown, where: string): string {
  const s = str(v, where);
  const m = /^@@cdkpf-ws:([^:@]+):Arn@@$/.exec(s);
  if (m) return wsToken(m[1], 'WorkspaceId');
  if (/^@@cdkpf-ws:[^:@]+:WorkspaceId@@$/.test(s)) return s;
  const a = WS_ARN_RE.exec(s);
  if (a) return a[3];
  // ARN でない値は CloudFormation のパターンが落とす。API にはそのまま ID として送る
  return s;
}

// ---------------------------------------------------------------- mapper

export interface WorkspaceCall {
  readonly create: Record<string, unknown>;
  readonly configuration?: Record<string, unknown>;
  readonly alertManager?: string;
  readonly logging?: Record<string, unknown>;
  readonly queryLogging?: Record<string, unknown>;
}

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** workspace は WorkspaceCall、それ以外は Create* / Put* の入力（workspaceId は印か直書きの ID）。 */
  readonly input: Record<string, unknown>;
}

export interface ApsApiInput {
  /** テンプレートの外で作るワークスペース（ARN の直書き -> 論理 ID の代わりの名前）。 */
  readonly standIns: Record<string, string>;
  readonly calls: ResourceCall[];
}

function mapWorkspace(p: Record<string, any>, where: string): WorkspaceCall {
  const create: Record<string, unknown> = {};
  if (p.Alias !== undefined) create.alias = str(p.Alias, `${where}.Alias`);
  if (p.KmsKeyArn !== undefined) create.kmsKeyArn = str(p.KmsKeyArn, `${where}.KmsKeyArn`);
  if (p.Tags !== undefined) create.tags = kvMap(p.Tags, `${where}.Tags`);
  const out: { -readonly [K in keyof WorkspaceCall]: WorkspaceCall[K] } = { create };
  if (p.WorkspaceConfiguration !== undefined) {
    const w = `${where}.WorkspaceConfiguration`;
    const c = obj(p.WorkspaceConfiguration, w);
    only(c, ['LimitsPerLabelSets', 'RetentionPeriodInDays', 'OutOfOrderTimeWindowInSeconds', 'RuleQueryOffsetInSeconds'], w);
    const cfg: Record<string, unknown> = {};
    if (c.LimitsPerLabelSets !== undefined) {
      cfg.limitsPerLabelSet = list(c.LimitsPerLabelSets, `${w}.LimitsPerLabelSets`).map((e, i) => {
        const ww = `${w}.LimitsPerLabelSets[${i}]`;
        const o = obj(e, ww);
        only(o, ['LabelSet', 'Limits'], ww);
        const r: Record<string, unknown> = {};
        if (o.Limits !== undefined) {
          const l = obj(o.Limits, `${ww}.Limits`);
          only(l, ['MaxSeries'], `${ww}.Limits`);
          r.limits = l.MaxSeries === undefined ? {} : { maxSeries: num(l.MaxSeries, `${ww}.Limits.MaxSeries`) };
        }
        if (o.LabelSet !== undefined) r.labelSet = kvMap(o.LabelSet, `${ww}.LabelSet`, 'Name', 'Value');
        return r;
      });
    }
    if (c.RetentionPeriodInDays !== undefined) cfg.retentionPeriodInDays = num(c.RetentionPeriodInDays, `${w}.RetentionPeriodInDays`);
    if (c.OutOfOrderTimeWindowInSeconds !== undefined) cfg.outOfOrderTimeWindowInSeconds = num(c.OutOfOrderTimeWindowInSeconds, `${w}.OutOfOrderTimeWindowInSeconds`);
    if (c.RuleQueryOffsetInSeconds !== undefined) cfg.ruleQueryOffsetInSeconds = num(c.RuleQueryOffsetInSeconds, `${w}.RuleQueryOffsetInSeconds`);
    // 空の WorkspaceConfiguration はハンドラが API を呼ばない（2026-12-17 us-east-1 で CREATE_COMPLETE、API 直叩きは
    // "Empty workspace configuration." で拒否）ので送らない
    if (Object.keys(cfg).length) out.configuration = cfg;
  }
  if (p.AlertManagerDefinition !== undefined) out.alertManager = str(p.AlertManagerDefinition, `${where}.AlertManagerDefinition`);
  if (p.LoggingConfiguration !== undefined) {
    const w = `${where}.LoggingConfiguration`;
    const l = obj(p.LoggingConfiguration, w);
    only(l, ['LogGroupArn'], w);
    // LogGroupArn の無い LoggingConfiguration もハンドラは API を呼ばない（2026-12-17 us-east-1 で CREATE_COMPLETE）
    if (l.LogGroupArn !== undefined) out.logging = { logGroupArn: str(l.LogGroupArn, `${w}.LogGroupArn`) };
  }
  if (p.QueryLoggingConfiguration !== undefined) {
    const w = `${where}.QueryLoggingConfiguration`;
    const q = obj(p.QueryLoggingConfiguration, w);
    only(q, ['Destinations'], w);
    const ql: Record<string, unknown> = {};
    if (q.Destinations !== undefined) {
      ql.destinations = list(q.Destinations, `${w}.Destinations`).map((d, i) => {
        const ww = `${w}.Destinations[${i}]`;
        const o = obj(d, ww);
        only(o, ['CloudWatchLogs', 'Filters'], ww);
        const r: Record<string, unknown> = {};
        if (o.CloudWatchLogs !== undefined) {
          const c = obj(o.CloudWatchLogs, `${ww}.CloudWatchLogs`);
          only(c, ['LogGroupArn'], `${ww}.CloudWatchLogs`);
          r.cloudWatchLogs = c.LogGroupArn === undefined ? {} : { logGroupArn: str(c.LogGroupArn, `${ww}.CloudWatchLogs.LogGroupArn`) };
        }
        if (o.Filters !== undefined) {
          const f = obj(o.Filters, `${ww}.Filters`);
          only(f, ['QspThreshold'], `${ww}.Filters`);
          r.filters = f.QspThreshold === undefined ? {} : { qspThreshold: num(f.QspThreshold, `${ww}.Filters.QspThreshold`) };
        }
        return r;
      });
    }
    out.queryLogging = ql;
  }
  return out;
}

function mapIgnore(v: unknown, where: string): Record<string, number> {
  const o = obj(v, where);
  only(o, ['Amount', 'Ratio'], where);
  const r: Record<string, number> = {};
  if (o.Amount !== undefined) r.amount = num(o.Amount, `${where}.Amount`);
  if (o.Ratio !== undefined) r.ratio = num(o.Ratio, `${where}.Ratio`);
  return r;
}

function mapAnomalyDetector(p: Record<string, any>, where: string): Record<string, unknown> {
  if (p.Workspace === undefined) throw new MapperError(`${where}: no Workspace`);
  const out: Record<string, unknown> = {};
  if (p.Workspace !== undefined) out.workspaceId = workspaceIdOf(p.Workspace, `${where}.Workspace`);
  if (p.Alias !== undefined) out.alias = str(p.Alias, `${where}.Alias`);
  if (p.EvaluationIntervalInSeconds !== undefined) out.evaluationIntervalInSeconds = num(p.EvaluationIntervalInSeconds, `${where}.EvaluationIntervalInSeconds`);
  if (p.MissingDataAction !== undefined) {
    const w = `${where}.MissingDataAction`;
    const m = obj(p.MissingDataAction, w);
    only(m, ['MarkAsAnomaly', 'Skip'], w);
    const r: Record<string, boolean> = {};
    if (m.MarkAsAnomaly !== undefined) r.markAsAnomaly = bool(m.MarkAsAnomaly, `${w}.MarkAsAnomaly`);
    if (m.Skip !== undefined) r.skip = bool(m.Skip, `${w}.Skip`);
    out.missingDataAction = r;
  }
  if (p.Configuration !== undefined) {
    const w = `${where}.Configuration`;
    const c = obj(p.Configuration, w);
    only(c, ['RandomCutForest'], w);
    const cfg: Record<string, unknown> = {};
    if (c.RandomCutForest !== undefined) {
      const ww = `${w}.RandomCutForest`;
      const f = obj(c.RandomCutForest, ww);
      only(f, ['Query', 'ShingleSize', 'SampleSize', 'IgnoreNearExpectedFromAbove', 'IgnoreNearExpectedFromBelow'], ww);
      const r: Record<string, unknown> = {};
      if (f.Query !== undefined) r.query = str(f.Query, `${ww}.Query`);
      if (f.ShingleSize !== undefined) r.shingleSize = num(f.ShingleSize, `${ww}.ShingleSize`);
      if (f.SampleSize !== undefined) r.sampleSize = num(f.SampleSize, `${ww}.SampleSize`);
      if (f.IgnoreNearExpectedFromAbove !== undefined) r.ignoreNearExpectedFromAbove = mapIgnore(f.IgnoreNearExpectedFromAbove, `${ww}.IgnoreNearExpectedFromAbove`);
      if (f.IgnoreNearExpectedFromBelow !== undefined) r.ignoreNearExpectedFromBelow = mapIgnore(f.IgnoreNearExpectedFromBelow, `${ww}.IgnoreNearExpectedFromBelow`);
      cfg.randomCutForest = r;
    }
    out.configuration = cfg;
  }
  if (p.Labels !== undefined) out.labels = kvMap(p.Labels, `${where}.Labels`);
  if (p.Tags !== undefined) out.tags = kvMap(p.Tags, `${where}.Tags`);
  return out;
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (!kind) throw new MapperError(`unsupported resource type ${type}`);
  const raw = props === undefined ? {} : props;
  if (!isObj(raw)) throw new MapperError(`${logicalId}.Properties: not an object`);
  only(raw, CFN_FIELDS[kind], logicalId);
  const p = resolveValue(raw, resources, logicalId) as Record<string, any>;
  let input: Record<string, unknown>;
  if (kind === 'workspace') {
    input = mapWorkspace(p, logicalId) as unknown as Record<string, unknown>;
  } else if (kind !== 'ad' && (kind === 'rp' ? p.WorkspaceArn : p.Workspace) === undefined) {
    // 必須。無ければ CloudFormation の検証が先に落とす（API には送れない）
    throw new MapperError(`${logicalId}: no ${kind === 'rp' ? 'WorkspaceArn' : 'Workspace'}`);
  } else if (kind === 'rgn') {
    input = {};
    if (p.Workspace !== undefined) input.workspaceId = workspaceIdOf(p.Workspace, `${logicalId}.Workspace`);
    if (p.Name !== undefined) input.name = str(p.Name, `${logicalId}.Name`);
    if (p.Data !== undefined) input.data = str(p.Data, `${logicalId}.Data`);
    if (p.Tags !== undefined) input.tags = kvMap(p.Tags, `${logicalId}.Tags`);
  } else if (kind === 'rp') {
    input = {};
    if (p.WorkspaceArn !== undefined) input.workspaceId = workspaceIdOf(p.WorkspaceArn, `${logicalId}.WorkspaceArn`);
    if (p.PolicyDocument !== undefined) input.policyDocument = str(p.PolicyDocument, `${logicalId}.PolicyDocument`);
  } else {
    input = mapAnomalyDetector(p, logicalId);
  }
  return { logicalId, kind, input };
}

/** テンプレートの外のワークスペースを指す ARN の直書き（自アカウント・us-east-1 のもの）。 */
function literalWorkspaceArns(template: any): string[] {
  const out = new Set<string>();
  for (const r of Object.values<any>(template?.Resources ?? {})) {
    const kind = KIND_OF[r?.Type];
    if (kind !== 'rgn' && kind !== 'rp' && kind !== 'ad') continue;
    const v = r.Properties?.[kind === 'rp' ? 'WorkspaceArn' : 'Workspace'];
    if (typeof v !== 'string') continue;
    const m = WS_ARN_RE.exec(localizeAccounts(v));
    if (m && m[1] === REGION && m[2] === EMULATOR_ACCOUNT) out.add(localizeAccounts(v));
  }
  return [...out].sort();
}

function replaceStrings(v: unknown, f: (s: string) => string): unknown {
  if (typeof v === 'string') return f(v);
  if (Array.isArray(v)) return v.map((x) => replaceStrings(x, f));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, replaceStrings(x, f)]));
  return v;
}

export function toApiInput(template: any): ApsApiInput {
  const resources: Record<string, any> = template?.Resources ?? {};
  const other = Object.keys(resources).filter((id) => KIND_OF[resources[id]?.Type] === undefined);
  if (other.length) throw new MapperError(`unsupported resources: ${other.map((id) => `${id} (${resources[id]?.Type})`).join(', ')}`);
  let calls: ResourceCall[] = [];
  for (const kind of ORDER) {
    for (const id of Object.keys(resources).sort()) {
      const r = resources[id];
      if (KIND_OF[r?.Type] !== kind) continue;
      if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
      calls.push(mapResource(r.Type, r.Properties, id, resources));
    }
  }
  if (!calls.length) throw new MapperError('no APS resource in the template');
  const standIns: Record<string, string> = {};
  for (const [i, arn] of literalWorkspaceArns(template).entries()) {
    const sid = `__standin${i}`;
    standIns[arn] = sid;
    const id = WS_ARN_RE.exec(arn)![3];
    calls = calls.map((c) => ({
      ...c,
      input: replaceStrings(c.input, (s) => (s === id ? wsToken(sid, 'WorkspaceId') : s.split(arn).join(wsToken(sid, 'Arn')))) as Record<string, unknown>,
    }));
  }
  return { standIns, calls };
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, AmpClient>();
function client(conn: EmulatorConnection): AmpClient {
  let c = clientCache.get(conn);
  if (!c) {
    c = new AmpClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const PENDING = new Set(['CREATING', 'UPDATING']);

/** 状態が落ち着くまで待つ。*_FAILED なら理由つきで返す。 */
async function settle(read: () => Promise<{ statusCode?: string; statusReason?: string } | undefined>): Promise<{ code: string; reason: string }> {
  let st: { statusCode?: string; statusReason?: string } | undefined;
  for (let i = 0; i < 60; i++) {
    st = await read();
    if (!PENDING.has(String(st?.statusCode))) break;
    await sleep(i < 10 ? 100 : 500);
  }
  return { code: String(st?.statusCode ?? ''), reason: String(st?.statusReason ?? '') };
}

class Rejected extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}
class Stuck extends Error {
  constructor(readonly stage: string, readonly code: string, message: string) { super(message); }
}

function substitute(v: unknown, ws: Record<string, { arn: string; id: string; endpoint: string }>): unknown {
  return replaceStrings(v, (s) => s.replace(TOKEN_RE, (m, id: string, attr: string) => {
    const w = ws[id];
    if (!w) return m;
    return attr === 'WorkspaceId' ? w.id : attr === 'PrometheusEndpoint' ? w.endpoint : w.arn;
  }));
}

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: unknown) => (b instanceof Uint8Array ? new TextDecoder().decode(b) : b);

/** 往復比較用の正規化（キー順、undefined を落とす）。 */
const view = canonicalJson;

async function step<T>(stage: string, logicalId: string, f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch (e) {
    if (e instanceof Rejected || e instanceof Stuck) throw e;
    const se = serviceError(e);
    if (!se) {
      // SDK のクライアント側検証（範囲・必須）はサービスへ届かない。API がそれを拒否するのと同じ扱い
      const name = String((e as any)?.name ?? '');
      if (/ValidationError|ParamValidation/.test(name)) throw new Rejected(name, `${logicalId}: ${name}: ${(e as Error).message}`);
      throw new Stuck(stage, '', String((e as Error)?.message ?? e));
    }
    if (se.status === 501 || se.code === 'NotImplemented') throw new Stuck('emulator-501', se.code, se.message);
    // CloudFormation の失敗理由と同じく「コード: 文面」で残す（meta.yaml#repro.expect と突き合わせるため）
    throw new Rejected(se.code, `${logicalId}: ${se.code}: ${se.message}`);
  }
}

async function readStage<T>(stage: string, f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch (e) {
    const se = serviceError(e);
    throw new Stuck(stage, se?.code ?? '', se?.message ?? String((e as Error)?.message ?? e));
  }
}

function failed(logicalId: string, what: string, st: { code: string; reason: string }): void {
  if (st.code === 'ACTIVE') return;
  if (PENDING.has(st.code)) throw new Stuck(`wait-${what}`, st.code, `${logicalId}: ${what} still ${st.code}`);
  throw new Rejected(`${what} ${st.code}`, `${logicalId}: ${what} status: ${st.code}. Reason: ${st.reason}`);
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: ApsApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = client(conn);
  const ws: Record<string, { arn: string; id: string; endpoint: string }> = {};
  const created: string[] = [];
  const mismatches: string[] = [];
  const createWorkspace = async (logicalId: string, input: Record<string, unknown>) => {
    const r = await step('create-workspace', logicalId, () => c.send(new CreateWorkspaceCommand({ ...(input as any), clientToken: randomBytes(16).toString('hex') })));
    const id = String(r.workspaceId);
    created.push(id);
    const st = await settle(async () => (await c.send(new DescribeWorkspaceCommand({ workspaceId: id }))).workspace?.status as any);
    failed(logicalId, 'Workspace', st);
    const d = (await c.send(new DescribeWorkspaceCommand({ workspaceId: id }))).workspace;
    ws[logicalId] = { arn: String(r.arn), id, endpoint: String(d?.prometheusEndpoint ?? '') };
    return d;
  };
  try {
    try {
      for (const sid of Object.values(api.standIns)) await createWorkspace(sid, {});
      for (const k of api.calls) {
        const input = substitute(k.input, ws) as Record<string, any>;
        if (k.kind === 'workspace') {
          const w = input as unknown as WorkspaceCall;
          const d = await createWorkspace(k.logicalId, w.create);
          mismatches.push(...subsetMismatches(view(w.create), view({ alias: d?.alias, kmsKeyArn: d?.kmsKeyArn, tags: d?.tags }), `${k.logicalId}.`));
          const workspaceId = ws[k.logicalId].id;
          if (w.configuration !== undefined) {
            await step('update-workspace-configuration', k.logicalId, () => c.send(new UpdateWorkspaceConfigurationCommand({ workspaceId, ...(w.configuration as any) })));
            const st = await settle(async () => (await c.send(new DescribeWorkspaceConfigurationCommand({ workspaceId }))).workspaceConfiguration?.status as any);
            failed(k.logicalId, 'WorkspaceConfiguration', st);
            const got = await readStage('get-workspace-configuration', () => c.send(new DescribeWorkspaceConfigurationCommand({ workspaceId })));
            mismatches.push(...subsetMismatches(view(w.configuration), view(got.workspaceConfiguration), `${k.logicalId}.WorkspaceConfiguration.`));
          }
          if (w.alertManager !== undefined) {
            await step('create-alert-manager-definition', k.logicalId, () => c.send(new CreateAlertManagerDefinitionCommand({ workspaceId, data: enc(w.alertManager!) })));
            const st = await settle(async () => (await c.send(new DescribeAlertManagerDefinitionCommand({ workspaceId }))).alertManagerDefinition?.status as any);
            failed(k.logicalId, 'AlertManagerDefinition', st);
            const got = await readStage('get-alert-manager-definition', () => c.send(new DescribeAlertManagerDefinitionCommand({ workspaceId })));
            mismatches.push(...subsetMismatches(w.alertManager, dec(got.alertManagerDefinition?.data), `${k.logicalId}.AlertManagerDefinition`));
          }
          if (w.logging !== undefined) {
            await step('create-logging-configuration', k.logicalId, () => c.send(new CreateLoggingConfigurationCommand({ workspaceId, ...(w.logging as any) })));
            const st = await settle(async () => (await c.send(new DescribeLoggingConfigurationCommand({ workspaceId }))).loggingConfiguration?.status as any);
            failed(k.logicalId, 'LoggingConfiguration', st);
            const got = await readStage('get-logging-configuration', () => c.send(new DescribeLoggingConfigurationCommand({ workspaceId })));
            mismatches.push(...subsetMismatches(view(w.logging), view(got.loggingConfiguration), `${k.logicalId}.LoggingConfiguration.`));
          }
          if (w.queryLogging !== undefined) {
            await step('create-query-logging-configuration', k.logicalId, () => c.send(new CreateQueryLoggingConfigurationCommand({ workspaceId, ...(w.queryLogging as any) })));
            const st = await settle(async () => (await c.send(new DescribeQueryLoggingConfigurationCommand({ workspaceId }))).queryLoggingConfiguration?.status as any);
            failed(k.logicalId, 'QueryLoggingConfiguration', st);
            const got = await readStage('get-query-logging-configuration', () => c.send(new DescribeQueryLoggingConfigurationCommand({ workspaceId })));
            mismatches.push(...subsetMismatches(view(w.queryLogging), view(got.queryLoggingConfiguration), `${k.logicalId}.QueryLoggingConfiguration.`));
          }
        } else if (k.kind === 'rgn') {
          const sent = { ...input, ...(input.data === undefined ? {} : { data: enc(input.data) }) };
          await step('create-rule-groups-namespace', k.logicalId, () => c.send(new CreateRuleGroupsNamespaceCommand(sent as any)));
          const desc = () => c.send(new DescribeRuleGroupsNamespaceCommand({ workspaceId: input.workspaceId, name: input.name }));
          const st = await settle(async () => (await desc()).ruleGroupsNamespace?.status as any);
          failed(k.logicalId, 'RuleGroupsNamespace', st);
          const got = (await readStage('get-rule-groups-namespace', desc)).ruleGroupsNamespace;
          const { workspaceId: _w, ...rest } = input;
          mismatches.push(...subsetMismatches(view(rest), view({ ...got, data: dec(got?.data) }), `${k.logicalId}.`));
        } else if (k.kind === 'rp') {
          await step('put-resource-policy', k.logicalId, () => c.send(new PutResourcePolicyCommand(input as any)));
          const desc = () => c.send(new DescribeResourcePolicyCommand({ workspaceId: input.workspaceId }));
          const st = await settle(async () => {
            const r = await desc();
            return { statusCode: r.policyStatus, statusReason: '' };
          });
          failed(k.logicalId, 'ResourcePolicy', st);
          const got = await readStage('get-resource-policy', desc);
          mismatches.push(...subsetMismatches(input.policyDocument, got.policyDocument, `${k.logicalId}.PolicyDocument`));
        } else {
          const r = await step('create-anomaly-detector', k.logicalId, () => c.send(new CreateAnomalyDetectorCommand({ ...(input as any), clientToken: randomBytes(16).toString('hex') })));
          const desc = () => c.send(new DescribeAnomalyDetectorCommand({ workspaceId: input.workspaceId, anomalyDetectorId: r.anomalyDetectorId }));
          const st = await settle(async () => (await desc()).anomalyDetector?.status as any);
          failed(k.logicalId, 'AnomalyDetector', st);
          const got = (await readStage('get-anomaly-detector', desc)).anomalyDetector;
          const { workspaceId: _w, ...rest } = input;
          mismatches.push(...subsetMismatches(view(rest), view(got), `${k.logicalId}.`));
        }
      }
    } catch (e) {
      if (e instanceof Rejected) return { outcome: 'rejected', errorCode: e.code, errorMessage: e.message };
      if (e instanceof Stuck) return { outcome: 'inconclusive', stage: e.stage, errorCode: e.code, errorMessage: e.message };
      const se = serviceError(e);
      return { outcome: 'inconclusive', stage: 'describe', errorCode: se?.code ?? '', errorMessage: se?.message ?? String((e as Error)?.message ?? e) };
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    // ワークスペースを消せば名前空間・ポリシー・異常検知も消える（エミュレータで実測、削除は即時）
    for (const id of created.reverse()) await c.send(new DeleteWorkspaceCommand({ workspaceId: id })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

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
  if (depth > 14 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 14) return [];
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

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, v * 10, 0.5, 2147483647])].filter((x) => x !== v);
}

/** 名前・別名の値域の代表（長さの境界と文字種）。 */
const NAME_SAMPLES = ['', 'a', '-a', '_a', '.a', 'a b', 'a/b', 'a:b', 'ä', '---', 'a'.repeat(64), 'a'.repeat(65), 'a'.repeat(100), 'a'.repeat(101), 'a'.repeat(128), 'a'.repeat(129)];
const NAME_KEYS = new Set(['Alias', 'Name']);

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k): k is string => typeof k === 'string');
    if (key === undefined) continue;
    if (typeof v === 'number') for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'string') {
      if (at.length === 1 && NAME_KEYS.has(key)) {
        for (const s of NAME_SAMPLES) if (s !== v) yield ['name', setAt(base, at, s)];
      } else if (v !== '') {
        yield ['empty-string', setAt(base, at, '')];
      }
    }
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

/** 文字列（Fn::Sub の本体も）に入った JSON のポリシー文書を、文書の中で 1 か所ずつ変える。 */
function* gPolicy(base: P): Gen {
  const raw = base.PolicyDocument;
  const wrapped = isObj(raw) && typeof raw['Fn::Sub'] === 'string';
  const text = wrapped ? raw['Fn::Sub'] : raw;
  if (typeof text !== 'string') return;
  let doc: any;
  try { doc = JSON.parse(text); } catch { return; }
  const put = (d: unknown): P => setAt(base, ['PolicyDocument'], wrapped ? { 'Fn::Sub': JSON.stringify(d) } : JSON.stringify(d));
  for (const [at] of nodes(doc)) yield ['policy-omission', put(deleteAt(doc, at))];
  const st = Array.isArray(doc.Statement) ? doc.Statement : [];
  for (const [i] of st.entries()) {
    for (const a of ['aps:*', '*', 'aps:RemoteWrite', 'aps:QueryMetrics', 'aps:CreateWorkspace', 'aps:Bogus', 's3:GetObject', ['aps:RemoteWrite', 'aps:GetSeries']]) {
      yield ['policy-action', put(setAt(doc, ['Statement', i, 'Action'], a))];
    }
    for (const e of ['Deny', 'allow', 'Bogus']) yield ['policy-effect', put(setAt(doc, ['Statement', i, 'Effect'], e))];
    for (const p of ['*', { AWS: '*' }, { Service: 'grafana.amazonaws.com' }, { AWS: `arn:aws:iam::${FOREIGN_ACCOUNT}:root` }, { AWS: 'not-an-arn' }]) {
      yield ['policy-principal', put(setAt(doc, ['Statement', i, 'Principal'], p))];
    }
    for (const r of ['*', 'arn:aws:aps:us-east-1:${AWS::AccountId}:workspace/ws-other', 'not-an-arn']) {
      if (wrapped || !r.includes('${')) yield ['policy-resource', put(setAt(doc, ['Statement', i, 'Resource'], r))];
    }
    yield ['policy-condition', put(setAt(doc, ['Statement', i, 'Condition'], { StringEquals: { 'aws:PrincipalOrgID': 'o-abc' } }))];
    yield ['policy-sid', put(setAt(doc, ['Statement', i, 'Sid'], 'S1'))];
  }
  if (st.length) yield ['policy-duplication', put(setAt(doc, ['Statement'], [...st, st[0]]))];
  for (const v of ['2008-10-17', '2012-10-18']) yield ['policy-version', put(setAt(doc, ['Version'], v))];
  yield ['policy-malformed', setAt(base, ['PolicyDocument'], wrapped ? { 'Fn::Sub': text.slice(0, -1) } : text.slice(0, -1))];
}

/** YAML 本文（AlertManagerDefinition、Data）を行単位で変える: 1 行ずつ消す、全体を空に。 */
function* gYaml(base: P): Gen {
  for (const key of ['AlertManagerDefinition', 'Data']) {
    const v = base[key];
    if (typeof v !== 'string') continue;
    const lines = v.split('\n');
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].trim()) continue;
      yield ['yaml-line-omission', setAt(base, [key], [...lines.slice(0, i), ...lines.slice(i + 1)].join('\n'))];
    }
    yield ['yaml-empty', setAt(base, [key], '')];
    yield ['yaml-not-yaml', setAt(base, [key], '{')];
  }
}

/** トップレベルに足す項目（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Record<Kind, [string, unknown[]][]>> = {
  workspace: [
    ['Alias', ['a', '']],
    ['Tags', [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }], [{ Key: '', Value: 'v' }]]],
    ['WorkspaceConfiguration', [
      { RetentionPeriodInDays: 1 }, { RetentionPeriodInDays: 0 }, { RetentionPeriodInDays: 1095 }, { RetentionPeriodInDays: 1096 },
      { OutOfOrderTimeWindowInSeconds: 600 }, { RuleQueryOffsetInSeconds: 60 }, {},
      { LimitsPerLabelSets: [{ LabelSet: [{ Name: 'env', Value: 'prod' }], Limits: { MaxSeries: 100 } }] },
      { LimitsPerLabelSets: [{ LabelSet: [], Limits: { MaxSeries: 100 } }] },
      { LimitsPerLabelSets: [{ LabelSet: [{ Name: 'env', Value: 'prod' }], Limits: {} }] },
    ]],
    ['LoggingConfiguration', [
      { LogGroupArn: { 'Fn::Sub': 'arn:aws:logs:us-east-1:${AWS::AccountId}:log-group:/aws/vendedlogs/cdkpf:*' } },
      { LogGroupArn: { 'Fn::Sub': 'arn:aws:logs:us-east-1:${AWS::AccountId}:log-group:/aws/vendedlogs/cdkpf' } }, {},
    ]],
    ['QueryLoggingConfiguration', [
      { Destinations: [{ CloudWatchLogs: { LogGroupArn: { 'Fn::Sub': 'arn:aws:logs:us-east-1:${AWS::AccountId}:log-group:/aws/vendedlogs/cdkpf:*' } }, Filters: { QspThreshold: 1000 } }] },
      { Destinations: [] },
    ]],
    ['AlertManagerDefinition', ['alertmanager_config: |\n  route:\n    receiver: r1\n  receivers:\n    - name: r1\n']],
  ],
  rgn: [
    ['Tags', [[{ Key: 'k', Value: 'v' }]]],
  ],
  rp: [],
  ad: [
    ['EvaluationIntervalInSeconds', [29, 30, 60, 86400, 86401]],
    ['MissingDataAction', [{ MarkAsAnomaly: true }, { Skip: true }, { MarkAsAnomaly: false }, { MarkAsAnomaly: true, Skip: true }, {}]],
    ['Labels', [[{ Key: 'k', Value: 'v' }], [{ Key: '1k', Value: 'v' }], [{ Key: 'k', Value: '' }], [{ Key: '__k', Value: 'v' }]]],
    ['Tags', [[{ Key: 'k', Value: 'v' }]]],
  ],
};

/** 異常検知の RandomCutForest に足す項目。 */
const RCF_ADDS: [string, unknown[]][] = [
  ['ShingleSize', [1, 2, 8, 1024, 1025]],
  ['SampleSize', [255, 256, 1024, 1025]],
  ['IgnoreNearExpectedFromAbove', [{ Amount: 1 }, { Ratio: 0.5 }, { Amount: -1 }, { Ratio: -0.1 }, { Amount: 0 }, { Ratio: 1.5 }, { Amount: 1, Ratio: 0.5 }, {}]],
  ['IgnoreNearExpectedFromBelow', [{ Amount: 1 }, { Ratio: 0.5 }, { Amount: -1 }, {}]],
];
const QUERIES = ['avg(up)', 'sum(rate(x[5m]))', 'max(up)', 'min(up)', 'count(up)', 'up', 'avg by (job) (up)', 'avg(up) by (job)', 'avg without (job) (up)',
  'rate(x[5m])', 'stddev(up)', 'topk(3, up)', 'sum(up) + 1', 'avg(', ''];

function* gAdds(kind: Kind, base: P): Gen {
  for (const [k, vals] of ADDS[kind]) {
    if (base[k] !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, [k], v)];
  }
  if (kind === 'ad' && isObj(base.Configuration?.RandomCutForest)) {
    const at = ['Configuration', 'RandomCutForest'];
    for (const [k, vals] of RCF_ADDS) {
      if (base.Configuration.RandomCutForest[k] !== undefined) continue;
      for (const v of vals) yield ['add', setAt(base, [...at, k], v)];
    }
    for (const q of QUERIES) yield ['query', setAt(base, [...at, 'Query'], q)];
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const aps: ApiFamily = {
  name: 'aps',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-aps-')).sort(),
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
      if (ft && ft.Type === pass.Resources[id].Type) for (const [kind, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gDuplicates, gValues, gPolicy, gYaml]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gAdds(kind, base)) yield [k, withProps(pass, id, p)];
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
