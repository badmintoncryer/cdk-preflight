/**
 * emulator-sweep の AWS X-Ray ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの X-Ray リソースを API で作る（論理 ID 順）:
 *   AWS::XRay::Group                   -> CreateGroup（GroupName / FilterExpression / InsightsConfiguration / Tags、項目名は同じ）
 *   AWS::XRay::SamplingRule            -> CreateSamplingRule（SamplingRule の中身と Tags、項目名は同じ）
 *   AWS::XRay::ResourcePolicy          -> PutResourcePolicy（PolicyName / PolicyDocument / BypassPolicyLockoutCheck）
 *   AWS::XRay::TransactionSearchConfig -> UpdateTraceSegmentDestination（Destination CloudWatchLogs と
 *                                         CloudWatchLogsConfiguration）、IndexingPercentage があれば
 *                                         UpdateIndexingRule（Default、Probabilistic.DesiredSamplingPercentage）
 * 受理されたら GetGroup / GetSamplingRules / ListResourcePolicies / GetTraceSegmentDestination + GetIndexingRules と
 * ListTagsForResource で往復を確かめ、作ったものを消す（TransactionSearchConfig は送り先を XRay に戻す）。
 *
 * Transaction Search を有効にするには、X-Ray が aws/spans と /aws/application-signals/data に書ける CloudWatch Logs の
 * リソースポリシーがアカウントに要る（AWS もエミュレータも、無ければ AccessDeniedException。エミュレータで実測）。
 * これはアカウントの状態なので、接続ごとに 1 度エミュレータの CloudWatch Logs に作っておく。
 *
 * マッパーは手書き。CloudFormation の型の読み替え（数値・真偽値の文字列 -> 値）だけをし、知らない項目は MapperError
 * （黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。SamplingRule の最上位の
 * RuleName / RuleARN / SamplingRuleRecord / SamplingRuleUpdate（旧形式。ハンドラーの扱いを測っていない）、
 * TransactionSearchConfig の AccountId（読み取り専用）、組み込み関数、X-Ray 以外のリソースも MapperError。
 *
 * アカウント: テンプレートの自アカウント 123456789012 はエミュレータの 000000000000 に読み替える（RuleARN など）。
 * 名前: X-Ray のグループ名・サンプリングルール名・ポリシー名はアカウントで一意だが、呼び出しのたびに消すので
 * テンプレートの名前をそのまま送る（名前の書式の検査を残すため）。
 */
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CloudWatchLogsClient, PutResourcePolicyCommand as PutLogsResourcePolicyCommand } from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateGroupCommand, CreateSamplingRuleCommand, DeleteGroupCommand, DeleteResourcePolicyCommand, DeleteSamplingRuleCommand,
  GetGroupCommand, GetIndexingRulesCommand, GetSamplingRulesCommand, GetTraceSegmentDestinationCommand,
  ListResourcePoliciesCommand, ListTagsForResourceCommand, PutResourcePolicyCommand, UpdateIndexingRuleCommand,
  UpdateTraceSegmentDestinationCommand, XRayClient,
} from '@aws-sdk/client-xray';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::XRay::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const TEMPLATE_ACCOUNT = '123456789012';

export type Kind = 'group' | 'rule' | 'policy' | 'search';
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Group`]: 'group',
  [`${NS}SamplingRule`]: 'rule',
  [`${NS}ResourcePolicy`]: 'policy',
  [`${NS}TransactionSearchConfig`]: 'search',
};
const ORDER: readonly Kind[] = ['search', 'group', 'rule', 'policy'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- mapper helpers

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function noIntrinsic(v: unknown, where: string): void {
  if (Array.isArray(v)) { v.forEach((x, i) => noIntrinsic(x, `${where}[${i}]`)); return; }
  if (!isObj(v)) return;
  const ks = Object.keys(v);
  if (ks.length === 1 && (ks[0] === 'Ref' || ks[0].startsWith('Fn::'))) throw new MapperError(`${where}: intrinsic ${ks[0]} is not supported`);
  for (const [k, x] of Object.entries(v)) noIntrinsic(x, `${where}.${k}`);
}

const localize = (s: string): string => s.split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return localize(v);
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

/** CloudFormation は数値の文字列を数値にして送る。 */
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

function tags(v: unknown, where: string): { Key: string; Value: string }[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((e, i) => {
    const o = obj(e, `${where}[${i}]`);
    only(o, ['Key', 'Value'], `${where}[${i}]`);
    if (o.Key === undefined || o.Value === undefined) throw new MapperError(`${where}[${i}]: Key and Value are required by the schema`);
    return { Key: str(o.Key, `${where}[${i}].Key`), Value: str(o.Value, `${where}[${i}].Value`) };
  });
}

// ---------------------------------------------------------------- mapper

export interface XRayCall {
  readonly id: string;
  readonly kind: Kind;
  readonly input: Record<string, any>;
  /** TransactionSearchConfig の IndexingPercentage（UpdateIndexingRule に送る）。 */
  readonly indexing?: number;
}

export function mapGroup(p: Record<string, any>, where: string): Record<string, any> {
  only(p, ['GroupName', 'FilterExpression', 'InsightsConfiguration', 'Tags'], where);
  if (p.GroupName === undefined) throw new MapperError(`${where}.GroupName: missing (required by the schema)`);
  const out: Record<string, any> = { GroupName: str(p.GroupName, `${where}.GroupName`) };
  if (p.FilterExpression !== undefined) out.FilterExpression = str(p.FilterExpression, `${where}.FilterExpression`);
  if (p.InsightsConfiguration !== undefined) {
    const w = `${where}.InsightsConfiguration`;
    const ic = obj(p.InsightsConfiguration, w);
    only(ic, ['InsightsEnabled', 'NotificationsEnabled'], w);
    const o: Record<string, boolean> = {};
    for (const k of ['InsightsEnabled', 'NotificationsEnabled']) if (ic[k] !== undefined) o[k] = bool(ic[k], `${w}.${k}`);
    out.InsightsConfiguration = o;
  }
  if (p.Tags !== undefined) out.Tags = tags(p.Tags, `${where}.Tags`);
  return out;
}

const RULE_STRINGS = ['RuleName', 'RuleARN', 'ResourceARN', 'ServiceName', 'ServiceType', 'Host', 'HTTPMethod', 'URLPath'] as const;
const RULE_NUMBERS = ['Priority', 'FixedRate', 'ReservoirSize', 'Version'] as const;

export function mapSamplingRule(p: Record<string, any>, where: string): Record<string, any> {
  only(p, ['SamplingRule', 'Tags'], where);
  if (p.SamplingRule === undefined) throw new MapperError(`${where}.SamplingRule: missing`);
  const w = `${where}.SamplingRule`;
  const r = obj(p.SamplingRule, w);
  only(r, [...RULE_STRINGS, ...RULE_NUMBERS, 'Attributes', 'SamplingRateBoost'], w);
  const rule: Record<string, any> = {};
  for (const k of RULE_STRINGS) if (r[k] !== undefined) rule[k] = str(r[k], `${w}.${k}`);
  for (const k of RULE_NUMBERS) if (r[k] !== undefined) rule[k] = num(r[k], `${w}.${k}`);
  if (r.Attributes !== undefined) {
    const a = obj(r.Attributes, `${w}.Attributes`);
    rule.Attributes = Object.fromEntries(Object.entries(a).map(([k, v]) => [k, str(v, `${w}.Attributes.${k}`)]));
  }
  if (r.SamplingRateBoost !== undefined) {
    const bw = `${w}.SamplingRateBoost`;
    const b = obj(r.SamplingRateBoost, bw);
    only(b, ['MaxRate', 'CooldownWindowMinutes'], bw);
    const o: Record<string, number> = {};
    for (const k of ['MaxRate', 'CooldownWindowMinutes']) if (b[k] !== undefined) o[k] = num(b[k], `${bw}.${k}`);
    rule.SamplingRateBoost = o;
  }
  const out: Record<string, any> = { SamplingRule: rule };
  if (p.Tags !== undefined) out.Tags = tags(p.Tags, `${where}.Tags`);
  return out;
}

export function mapResourcePolicy(p: Record<string, any>, where: string): Record<string, any> {
  only(p, ['PolicyName', 'PolicyDocument', 'BypassPolicyLockoutCheck'], where);
  for (const k of ['PolicyName', 'PolicyDocument']) if (p[k] === undefined) throw new MapperError(`${where}.${k}: missing (required by the schema)`);
  if (typeof p.PolicyDocument !== 'string') throw new MapperError(`${where}.PolicyDocument: the schema types it as a string`);
  const out: Record<string, any> = { PolicyName: str(p.PolicyName, `${where}.PolicyName`), PolicyDocument: localize(p.PolicyDocument) };
  if (p.BypassPolicyLockoutCheck !== undefined) out.BypassPolicyLockoutCheck = bool(p.BypassPolicyLockoutCheck, `${where}.BypassPolicyLockoutCheck`);
  return out;
}

export function mapTransactionSearch(p: Record<string, any>, where: string): { input: Record<string, any>; indexing?: number } {
  only(p, ['IndexingPercentage', 'CloudWatchLogsConfiguration'], where);
  const input: Record<string, any> = { Destination: 'CloudWatchLogs' };
  if (p.CloudWatchLogsConfiguration !== undefined) {
    const w = `${where}.CloudWatchLogsConfiguration`;
    const c = obj(p.CloudWatchLogsConfiguration, w);
    only(c, ['SpansLogGroupKmsKeyId'], w);
    input.CloudWatchLogsConfiguration = c.SpansLogGroupKmsKeyId === undefined ? {} : { SpansLogGroupKmsKeyId: str(c.SpansLogGroupKmsKeyId, `${w}.SpansLogGroupKmsKeyId`) };
  }
  return { input, ...(p.IndexingPercentage === undefined ? {} : { indexing: num(p.IndexingPercentage, `${where}.IndexingPercentage`) }) };
}

export function targetsOf(template: any): string[] {
  const rs: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const others = Object.keys(rs).filter((k) => KIND_OF[rs[k]?.Type] === undefined);
  if (others.length) throw new MapperError(`resources other than X-Ray: ${others.map((k) => `${k} (${rs[k]?.Type})`).join(', ')}`);
  const ids = Object.keys(rs).sort();
  if (!ids.length) throw new MapperError('no X-Ray resource in the template');
  return ids;
}

export function toApiInput(template: any): XRayCall[] {
  const rs: Record<string, any> = template.Resources;
  const calls: XRayCall[] = [];
  for (const id of targetsOf(template)) {
    const res = rs[id];
    only(res, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy', 'Metadata'], id);
    const where = `${id}.Properties`;
    const props = res.Properties === undefined ? {} : obj(res.Properties, where);
    noIntrinsic(props, where);
    const kind = KIND_OF[res.Type];
    if (kind === 'group') calls.push({ id, kind, input: mapGroup(props, where) });
    else if (kind === 'rule') calls.push({ id, kind, input: mapSamplingRule(props, where) });
    else if (kind === 'policy') calls.push({ id, kind, input: mapResourcePolicy(props, where) });
    else calls.push({ id, kind, ...mapTransactionSearch(props, where) });
  }
  // 依存の順（送り先 -> グループ -> ルール -> ポリシー）、同じ種類の中は論理 ID 順
  return calls.sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly xray: XRayClient; readonly logs: CloudWatchLogsClient; logsPolicy?: boolean }
const clients = new WeakMap<EmulatorConnection, Clients>();
function cs(conn: EmulatorConnection): Clients {
  let c = clients.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const xray = new XRayClient(clientConfig(conn));
    const logs = new CloudWatchLogsClient(clientConfig(conn));
    localOnly(xray, host);
    localOnly(logs, host);
    c = { xray, logs };
    clients.set(conn, c);
  }
  return c;
}

/** Transaction Search の前提（アカウントの状態）: X-Ray が spans を書ける CloudWatch Logs のリソースポリシー。 */
async function ensureLogsPolicy(c: Clients): Promise<void> {
  if (c.logsPolicy) return;
  const doc = {
    Version: '2012-10-17',
    Statement: [{
      Sid: 'TransactionSearchXRayAccess',
      Effect: 'Allow',
      Principal: { Service: 'xray.amazonaws.com' },
      Action: 'logs:PutLogEvents',
      Resource: [
        `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:aws/spans:*`,
        `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:/aws/application-signals/data:*`,
      ],
      Condition: { ArnLike: { 'aws:SourceArn': `arn:aws:xray:${REGION}:${EMULATOR_ACCOUNT}:*` }, StringEquals: { 'aws:SourceAccount': EMULATOR_ACCOUNT } },
    }],
  };
  await c.logs.send(new PutLogsResourcePolicyCommand({ policyName: 'cdkpf-xray-transaction-search', policyDocument: JSON.stringify(doc) }));
  c.logsPolicy = true;
}

const stripMeta = (x: any): any => { const { $metadata: _m, ...rest } = x ?? {}; return rest; };

/** タグは順序を問わず Key -> Value で比べる。 */
function tagMismatches(sent: { Key: string; Value: string }[] | undefined, got: any[] | undefined, at: string): string[] {
  if (sent === undefined) return [];
  const m = (l: any[]) => JSON.stringify(l.map((t) => [t.Key, t.Value]).sort());
  return m(sent) === m(got ?? []) ? [] : [`${at}Tags: submitted ${m(sent)} != returned ${m(got ?? [])}`];
}

/** ListTagsForResource はページを分けて返す（50 件で 2 ページになる。エミュレータで実測）。 */
async function listTags(c: Clients, arn: string | undefined): Promise<any[]> {
  const out: any[] = [];
  let token: string | undefined;
  do {
    const r = await c.xray.send(new ListTagsForResourceCommand({ ResourceARN: arn, NextToken: token }));
    out.push(...(r.Tags ?? []));
    token = r.NextToken;
  } while (token);
  return out;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let calls: XRayCall[];
  try {
    calls = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = cs(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  try {
    if (calls.some((x) => x.kind === 'search')) {
      try { await ensureLogsPolicy(c); } catch (e) { return fail('logs-policy', e); }
    }
    for (const x of calls) {
      const at = `${x.id}.`;
      let created: any;
      try {
        if (x.kind === 'group') {
          created = (await c.xray.send(new CreateGroupCommand(x.input as any))).Group;
          const arn = created?.GroupARN;
          cleanup.push(() => c.xray.send(new DeleteGroupCommand({ GroupARN: arn })));
        } else if (x.kind === 'rule') {
          created = (await c.xray.send(new CreateSamplingRuleCommand(x.input as any))).SamplingRuleRecord;
          const arn = created?.SamplingRule?.RuleARN;
          cleanup.push(() => c.xray.send(new DeleteSamplingRuleCommand({ RuleARN: arn })));
        } else if (x.kind === 'policy') {
          created = stripMeta(await c.xray.send(new PutResourcePolicyCommand(x.input as any)));
          cleanup.push(() => c.xray.send(new DeleteResourcePolicyCommand({ PolicyName: x.input.PolicyName })));
        } else {
          cleanup.push(() => c.xray.send(new UpdateTraceSegmentDestinationCommand({ Destination: 'XRay' })));
          await c.xray.send(new UpdateTraceSegmentDestinationCommand(x.input as any));
          if (x.indexing !== undefined) {
            await c.xray.send(new UpdateIndexingRuleCommand({ Name: 'Default', Rule: { Probabilistic: { DesiredSamplingPercentage: x.indexing } } }));
          }
        }
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`create:${x.id}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${x.id}: ${se.message}` };
      }
      try {
        if (x.kind === 'group') {
          const got = (await c.xray.send(new GetGroupCommand({ GroupARN: created?.GroupARN }))).Group;
          const { Tags: sentTags, ...rest } = x.input;
          mismatches.push(...subsetMismatches(canonicalJson(rest), canonicalJson(got), at));
          if (sentTags !== undefined) {
            mismatches.push(...tagMismatches(sentTags, await listTags(c, created?.GroupARN), at));
          }
        } else if (x.kind === 'rule') {
          const arn = created?.SamplingRule?.RuleARN;
          const recs = (await c.xray.send(new GetSamplingRulesCommand({}))).SamplingRuleRecords ?? [];
          const got = recs.find((r) => r.SamplingRule?.RuleARN === arn)?.SamplingRule;
          if (!got) mismatches.push(`${at}SamplingRule: not listed by GetSamplingRules`);
          else mismatches.push(...subsetMismatches(canonicalJson(ruleView(x.input.SamplingRule)), canonicalJson(got), `${at}SamplingRule.`));
          if (x.input.Tags !== undefined) {
            mismatches.push(...tagMismatches(x.input.Tags, await listTags(c, arn), at));
          }
        } else if (x.kind === 'policy') {
          const ps = (await c.xray.send(new ListResourcePoliciesCommand({}))).ResourcePolicies ?? [];
          const got = ps.find((p) => p.PolicyName === x.input.PolicyName);
          if (!got) mismatches.push(`${at}PolicyName: not listed by ListResourcePolicies`);
          else if (JSON.stringify(canonicalJson(JSON.parse(x.input.PolicyDocument))) !== JSON.stringify(canonicalJson(JSON.parse(got.PolicyDocument ?? 'null')))) {
            mismatches.push(`${at}PolicyDocument: returned document differs`);
          }
        } else {
          const d = stripMeta(await c.xray.send(new GetTraceSegmentDestinationCommand({})));
          if (d.Destination !== 'CloudWatchLogs') mismatches.push(`${at}Destination: submitted "CloudWatchLogs" != returned ${JSON.stringify(d.Destination)}`);
          if (d.Status === 'FAILED') return { outcome: 'rejected', errorCode: 'TraceSegmentDestinationFailed', errorMessage: `${x.id}: destination status FAILED` };
          if (x.indexing !== undefined) {
            const rules = (await c.xray.send(new GetIndexingRulesCommand({}))).IndexingRules ?? [];
            const got = rules.find((r) => r.Name === 'Default')?.Rule?.Probabilistic?.DesiredSamplingPercentage;
            if (got !== x.indexing) mismatches.push(`${at}IndexingPercentage: submitted ${x.indexing} != returned ${JSON.stringify(got)}`);
          }
        }
      } catch (e) {
        return fail(`get:${x.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

/** 往復比較用: RuleARN はサービスが付け直す（名前から組む）ので、名前があるときは比べない。送る入力は変えない。 */
export function ruleView(rule: Record<string, any>): Record<string, any> {
  const v = clone(rule);
  if (v.RuleName !== undefined) delete v.RuleARN;
  return v;
}

// ---------------------------------------------------------------- template helpers

const propsAt = (t: any, id: string): Record<string, any> => t.Resources[id].Properties ?? {};

function withProps(t: any, id: string, props: Record<string, any>): any {
  const n = clone(t);
  n.Resources[id].Properties = clone(props);
  return n;
}

/** Properties の中の葉と中間ノードのパス（削除の候補）。 */
function* nodes(v: unknown, at: string[] = []): Iterable<string[]> {
  if (!isObj(v)) return;
  for (const [k, x] of Object.entries(v)) {
    yield [...at, k];
    yield* nodes(x, [...at, k]);
  }
}

function deleteAt(props: Record<string, any>, at: string[]): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) o = o[k];
  delete o[at[at.length - 1]];
  return n;
}

function setAt(props: Record<string, any>, at: string[], value: unknown): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) { if (!isObj(o[k])) o[k] = {}; o = o[k]; }
  o[at[at.length - 1]] = clone(value);
  return n;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const a = (n: number, ch = 'a') => ch.repeat(n);

export const RULE_VALUES: Record<string, unknown[]> = {
  RuleName: ['', 'r', a(32), a(33), 'Default', 'default', 'DEFAULT', 'my rule', 'my/rule', 'r_1.x-y', 'r:1', 'r@1', 'ルール'],
  Priority: [0, 1, 9999, 10000, -1, 1.5, '5'],
  FixedRate: [0, 1, 1.01, -0.1, 0.5, '0.5'],
  ReservoirSize: [0, -1, 2147483647, 2147483648, 1.5],
  Host: ['', '*', a(64), a(65), 'example.com', 'Example.COM'],
  HTTPMethod: ['', '*', 'GET', 'get', a(10, 'A'), a(11, 'A'), 'BOGUS'],
  URLPath: ['', '*', '/a', `/${a(127)}`, `/${a(128)}`, 'a b'],
  ServiceName: ['', '*', a(64), a(65), 'svc name'],
  ServiceType: ['', '*', 'AWS::EC2::Instance', 'AWS::Lambda::Function', a(64), a(65), 'Bogus'],
  ResourceARN: ['', '*', 'arn:aws:lambda:us-east-1:123456789012:function:f', 'arn:aws:*', a(500), a(501), 'not-an-arn'],
  Version: [0, 1, 2, '1'],
  Attributes: [{}, { k: 'v' }, { '': 'v' }, { k: '' }, { [a(32)]: a(32) }, { [a(33)]: 'v' }, { k: a(33) },
    Object.fromEntries(Array.from({ length: 5 }, (_, i) => [`a${i}`, 'v'])), Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`a${i}`, 'v'])),
    { 'http.url': '*' }, { 'k*': 'v?' }],
  SamplingRateBoost: [{ MaxRate: 0.5, CooldownWindowMinutes: 1 }, { MaxRate: 0, CooldownWindowMinutes: 1 }, { MaxRate: 1, CooldownWindowMinutes: 60 },
    { MaxRate: 1.1, CooldownWindowMinutes: 1 }, { MaxRate: -0.1, CooldownWindowMinutes: 1 }, { MaxRate: 0.5, CooldownWindowMinutes: 0 },
    { MaxRate: 0.5, CooldownWindowMinutes: 1440 }, { MaxRate: 0.5, CooldownWindowMinutes: 1441 }, { MaxRate: 0.5, CooldownWindowMinutes: 100000 },
    { MaxRate: 0.01, CooldownWindowMinutes: 1 }, { MaxRate: 0.05, CooldownWindowMinutes: 1 }, { MaxRate: 0.5 }, { CooldownWindowMinutes: 1 }, {}],
};

export const TAG_VALUES: unknown[] = [[], [{ Key: 'k', Value: 'v' }], [{ Key: 'k', Value: '' }], [{ Key: 'aws:x', Value: 'v' }], [{ Key: a(128), Value: 'v' }], [{ Key: a(129), Value: 'v' }],
  [{ Key: 'k', Value: a(256) }], [{ Key: 'k', Value: a(257) }], [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }],
  Array.from({ length: 50 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })), Array.from({ length: 51 }, (_, i) => ({ Key: `k${i}`, Value: 'v' }))];

export const GROUP_NAMES = ['', 'g', a(32), a(33), 'Default', 'default', 'my group', 'g/1', 'g_1.x-y', 'g:1', 'g@1', 'g#1', 'グループ'];
export const FILTERS: unknown[] = ['', 'service("a")', 'responsetime > 5', 'service("a") AND fault', 'bogus(', 'service(', 'annotation.k = "v"',
  `service("${a(1990)}")`, `service("${a(2000)}")`, '*'];
const INSIGHTS: unknown[] = [{}, { InsightsEnabled: true }, { InsightsEnabled: false }, { NotificationsEnabled: true }, { NotificationsEnabled: false },
  { InsightsEnabled: true, NotificationsEnabled: true }, { InsightsEnabled: true, NotificationsEnabled: false },
  { InsightsEnabled: false, NotificationsEnabled: true }, { InsightsEnabled: false, NotificationsEnabled: false }, { InsightsEnabled: 'true' }];

const DOC = (stmt: Record<string, unknown>) => JSON.stringify({ Version: '2012-10-17', Statement: [{ Sid: 'A', Effect: 'Allow', Principal: { Service: 'sns.amazonaws.com' }, Action: ['xray:PutTraceSegments'], Resource: '*', ...stmt }] });
export const POLICY_NAMES = ['', 'p', a(128), a(129), 'p_1.x-y+=,@', 'p 1', 'p/1', 'p:1', 'ぽ'];
export const POLICY_DOCS: unknown[] = [DOC({}), DOC({ Action: ['xray:*'] }), DOC({ Action: ['s3:GetObject'] }), DOC({ Action: 'xray:PutTraceSegments' }),
  DOC({ Action: ['xray:GetTraceSummaries'] }), DOC({ Principal: '*' }), DOC({ Principal: { AWS: 'arn:aws:iam::123456789012:root' } }), DOC({ Effect: 'Deny' }),
  DOC({ Resource: 'arn:aws:xray:us-east-1:123456789012:group/x' }), DOC({ Condition: { StringEquals: { 'aws:SourceAccount': '123456789012' } } }),
  '{"Version":"2012-10-17","Statement":[', '{}', '{"Version":"2012-10-17","Statement":[]}', DOC({ NotAction: ['s3:*'], Action: undefined }),
  JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'sns.amazonaws.com' }, Action: 'xray:PutTraceSegments', Resource: '*' }] }),
  `${DOC({}).slice(0, -2)},${JSON.stringify({ Sid: 'B', Effect: 'Allow', Principal: { Service: 'sns.amazonaws.com' }, Action: 'xray:PutTraceSegments', Resource: '*', Pad: a(5200) })}]}`];

export const SEARCH_VALUES: Props[] = [{}, { IndexingPercentage: 0 }, { IndexingPercentage: 1 }, { IndexingPercentage: 0.5 }, { IndexingPercentage: 100 },
  { IndexingPercentage: 101 }, { IndexingPercentage: -1 }, { IndexingPercentage: '10' },
  { CloudWatchLogsConfiguration: {} },
  { CloudWatchLogsConfiguration: { SpansLogGroupKmsKeyId: 'arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab' } },
  { CloudWatchLogsConfiguration: { SpansLogGroupKmsKeyId: 'arn:aws:kms:us-east-1:123456789012:alias/x' } },
  { CloudWatchLogsConfiguration: { SpansLogGroupKmsKeyId: '1234abcd-12ab-34cd-56ef-1234567890ab' } },
  { CloudWatchLogsConfiguration: { SpansLogGroupKmsKeyId: 'arn:aws:kms:us-west-2:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab' } },
  { IndexingPercentage: 10, CloudWatchLogsConfiguration: {} }];

/** fail から pass への差分を 1 か所ずつ戻す/進める（fail の違反を pass の中で 1 側面だけ持ち込む）。 */
function* gFromFail(pass: Props, fail: Props): Gen {
  const leaves = (v: unknown, at: string[] = []): [string[], unknown][] => (isObj(v) && Object.keys(v).length
    ? Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k])) : [[at, v]]);
  const get = (o: unknown, at: string[]) => at.reduce<any>((x, k) => (isObj(x) ? x[k] : undefined), o);
  for (const [at, v] of leaves(fail)) {
    if (!at.length || JSON.stringify(get(pass, at)) === JSON.stringify(v)) continue;
    yield ['from-fail', setAt(pass, at, v)];
  }
  for (const [at] of leaves(pass)) if (at.length && get(fail, at) === undefined) yield ['from-fail-omission', deleteAt(pass, at)];
}

function* gOmission(base: Props): Gen {
  for (const at of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gTags(base: Props): Gen {
  for (const t of TAG_VALUES) yield ['tags', { ...clone(base), Tags: clone(t) }];
}

function* gRule(base: Props): Gen {
  const r = isObj(base.SamplingRule) ? base.SamplingRule : {};
  for (const [k, vs] of Object.entries(RULE_VALUES)) {
    for (const v of vs) yield [k in r ? `value-${k}` : `added-${k}`, setAt(base, ['SamplingRule', k], v)];
  }
  // 名前と ARN の組
  const arn = (n: string) => `arn:aws:xray:us-east-1:123456789012:sampling-rule/${n}`;
  const name = typeof r.RuleName === 'string' ? r.RuleName : 'pfxr-x';
  const noName = deleteAt(setAt(base, ['SamplingRule', 'RuleName'], name), ['SamplingRule', 'RuleName']);
  for (const v of [arn(name), arn('other'), arn(''), 'arn:aws:xray:us-east-1:123456789012:group/x', 'not-an-arn', '']) {
    yield ['rule-arn', setAt(base, ['SamplingRule', 'RuleARN'], v)];
    yield ['rule-arn-only', setAt(noName, ['SamplingRule', 'RuleARN'], v)];
  }
  yield* gTags(base);
}

function* gGroup(base: Props): Gen {
  for (const n of GROUP_NAMES) yield ['group-name', { ...clone(base), GroupName: n }];
  for (const f of FILTERS) yield ['filter', { ...clone(base), FilterExpression: f }];
  for (const i of INSIGHTS) yield ['insights', { ...clone(base), InsightsConfiguration: clone(i) }];
  for (const i of INSIGHTS) { const n = clone(base); delete n.FilterExpression; n.InsightsConfiguration = clone(i); yield ['insights-no-filter', n]; }
  yield* gTags(base);
}

function* gPolicy(base: Props): Gen {
  for (const n of POLICY_NAMES) yield ['policy-name', { ...clone(base), PolicyName: n }];
  for (const d of POLICY_DOCS) yield ['policy-document', { ...clone(base), PolicyDocument: d }];
  for (const b of [true, false]) yield ['bypass', { ...clone(base), BypassPolicyLockoutCheck: b }];
}

/** テンプレートに 2 つ目の同種リソース（同じ名前 / 別の名前）を足す。名前の一意性と件数の検査を見るため。 */
function* gSecond(t: any, id: string): Iterable<Mutant> {
  const res = t.Resources[id];
  const kind = KIND_OF[res.Type];
  const twin = (props: Props) => { const n = clone(t); n.Resources[`${id}Twin`] = { Type: res.Type, Properties: props }; return n; };
  const p = clone(res.Properties ?? {});
  if (kind === 'group') {
    yield ['second-same-name', twin(p)];
    yield ['second-other-name', twin({ ...p, GroupName: `${String(p.GroupName ?? 'g').slice(0, 28)}-two` })];
  } else if (kind === 'rule' && isObj(p.SamplingRule)) {
    yield ['second-same-name', twin(p)];
    yield ['second-other-name', twin({ ...p, SamplingRule: { ...p.SamplingRule, RuleName: `${String(p.SamplingRule.RuleName ?? 'r').slice(0, 28)}-two` } })];
  } else if (kind === 'policy') {
    yield ['second-same-name', twin(p)];
    yield ['second-other-name', twin({ ...p, PolicyName: `${String(p.PolicyName ?? 'p')}-two` })];
  } else if (kind === 'search') {
    yield ['second-search', twin(p)];
  }
}

/** ほかの種類の最小のリソースを足す（パック全体のルールにその種類の入力を見せる）。 */
const MINIMAL: Record<Kind, Props> = {
  group: { GroupName: 'pfxr-cross-g', FilterExpression: 'service("cdkpf-no-such-service")' },
  rule: { SamplingRule: { RuleName: 'pfxr-cross-r', Priority: 9100, FixedRate: 0.05, ReservoirSize: 1, Host: '*', HTTPMethod: '*', URLPath: '*', ServiceName: '*', ServiceType: '*', ResourceARN: '*', Version: 1 } },
  policy: { PolicyName: 'pfxr-cross-p', PolicyDocument: DOC({}) },
  search: {},
};

function* gSearch(t: any, id: string): Iterable<Mutant> {
  for (const v of SEARCH_VALUES) {
    const n = clone(t);
    n.Resources = { [id]: n.Resources[id], Search: { Type: `${NS}TransactionSearchConfig`, Properties: clone(v) } };
    yield ['transaction-search', n];
  }
}

// ---------------------------------------------------------------- known gaps

export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const xray: ApiFamily = {
  name: 'xray',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-xray-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = Object.keys(pass?.Resources ?? {}).filter((x) => KIND_OF[pass.Resources[x]?.Type] !== undefined).sort();
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (ft && ft.Type === pass.Resources[id].Type) for (const [k, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [k, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const [k, p] of gOmission(base)) yield [k, withProps(pass, id, p)];
      const g = kind === 'group' ? gGroup : kind === 'rule' ? gRule : kind === 'policy' ? gPolicy : undefined;
      if (g) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      yield* gSecond(pass, id);
      for (const other of ['group', 'rule', 'policy', 'search'] as Kind[]) {
        if (other === kind) continue;
        const n = clone(pass);
        n.Resources.Cross = { Type: Object.keys(KIND_OF).find((tp) => KIND_OF[tp] === other), Properties: clone(MINIMAL[other]) };
        yield ['cross-type', n];
      }
      if (kind === 'group') yield* gSearch(pass, id);
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    let ids: string[];
    try { ids = targetsOf(template); } catch { return; }
    for (const id of ids) {
      if (ids.length > 1) { const n = clone(template); delete n.Resources[id]; yield [`remove ${id}`, n]; }
      const props = propsAt(template, id);
      for (const at of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
