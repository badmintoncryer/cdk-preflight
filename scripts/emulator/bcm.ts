/**
 * emulator-sweep の AWS Billing Conductor ファミリー（AWS::BillingConductor::PricingRule / PricingPlan / BillingGroup /
 * CustomLineItem）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの価格ルール、価格プラン、請求グループ、カスタム明細を
 * この順（参照の順）に、それぞれ論理 ID 順で CreatePricingRule / CreatePricingPlan / CreateBillingGroup /
 * CreateCustomLineItem で作り、受理されたら List*（Filters.Arns）/ ListPricingRulesAssociatedToPricingPlan
 * で往復を確かめ（タグはエミュレータが返さないので比べない）、逆順に消す。
 *
 * エミュレータ（1.0.1111）の Billing Conductor は、組織の管理アカウントにしか答えない（AWS と同じく
 * "Only payer account is authorized" の AccessDenied）。接続ごとに 1 回 DescribeOrganization し、組織が無ければ
 * CreateOrganization する。エミュレータの組織にはそのアカウント（000000000000）しか居ない（CreateAccount は
 * 未実装）ので、テンプレートのアカウント 123456789012 と AWS::AccountId をそのアカウントに読み替える。ほかの
 * アカウント ID は書かれたまま送り、"is not a part of the consolidated billing family" はアカウントの状態として
 * inconclusive にする。
 *
 * CloudFormation のレジストリスキーマ（aws-billingconductor-*.json）と SDK のモデル（@aws-sdk/client-billingconductor
 * 3.1193.0）を 2026-12-18 に突き合わせた。項目名は同じで、違うのは:
 *   Tags: CloudFormation は Key/Value のリスト、API は map
 *   CustomLineItem の CustomLineItemChargeDetails -> ChargeDetails、
 *   Percentage.ChildAssociatedResources -> Percentage.AssociatedValues
 *   CustomLineItem の Description は API では必須、CloudFormation では任意（書かれていなければ送らない。
 *   ハンドラーが何を送るかは確かめていない）
 * 読み取り専用の項目（Arn、Size、Status、CurrencyCode、ProductCode など）は CloudFormation が受け付けないので MapperError。
 * スキーマに無い項目、組み込み関数（下の参照を除く）、Condition、ほかのリソースタイプも MapperError。
 *
 * 参照: テンプレートの価格ルール / 価格プラン / 請求グループ / カスタム明細への Ref と Fn::GetAtt Arn（どれも
 * Ref が ARN を返す）は、作ったものの ARN に置き換える。
 *
 * 実機の確認について（2026-12-18、workload-dev 502761806921 us-east-1）: このアカウントは組織の管理アカウントで
 * ないので、Billing Conductor の API はスキーマの検証（名前の正規表現など）を過ぎると、意味の検証より前に
 * "Only payer account is authorized" の AccessDenied で止まる（Scope SERVICE で Service 無しも同じ）。
 * エミュレータが拒む意味の制約は、実機では確かめられない。
 */
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  BillingconductorClient, CreateBillingGroupCommand, CreateCustomLineItemCommand, CreatePricingPlanCommand, CreatePricingRuleCommand,
  DeleteBillingGroupCommand, DeleteCustomLineItemCommand, DeletePricingPlanCommand, DeletePricingRuleCommand,
  ListBillingGroupsCommand, ListCustomLineItemsCommand, ListPricingPlansCommand, ListPricingRulesAssociatedToPricingPlanCommand,
  ListPricingRulesCommand,
} from '@aws-sdk/client-billingconductor';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateOrganizationCommand, DescribeOrganizationCommand, OrganizationsClient } from '@aws-sdk/client-organizations';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { rerandomize } from './rds';

// ---------------------------------------------------------------- constants

export const RULE = 'AWS::BillingConductor::PricingRule';
export const PLAN = 'AWS::BillingConductor::PricingPlan';
export const GROUP = 'AWS::BillingConductor::BillingGroup';
export const ITEM = 'AWS::BillingConductor::CustomLineItem';
/** 作る順（参照の順）。 */
export const ORDER = [RULE, PLAN, GROUP, ITEM] as const;
export type Kind = typeof ORDER[number];
const ACCOUNT = '000000000000';
const TEMPLATE_ACCOUNT = '123456789012';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v) || intrinsic(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function list(v: unknown, where: string): unknown[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v;
}

function str(v: unknown, where: string): string {
  if (intrinsic(v)) throw new MapperError(`${where}: intrinsic functions are not supported`);
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

function num(v: unknown, where: string): number {
  if (intrinsic(v)) throw new MapperError(`${where}: intrinsic functions are not supported`);
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

function tags(v: unknown, where: string): Record<string, string> {
  const out: Record<string, string> = {};
  list(v, where).forEach((t, i) => {
    const o = obj(t, `${where}[${i}]`);
    only(o, ['Key', 'Value'], `${where}[${i}]`);
    out[str(o.Key, `${where}[${i}].Key`)] = o.Value === undefined ? '' : str(o.Value, `${where}[${i}].Value`);
  });
  return out;
}

/** アカウント ID: テンプレートのアカウントと AWS::AccountId はエミュレータのアカウントに。 */
export function account(v: unknown, where: string): string {
  if (isObj(v) && Object.keys(v).length === 1 && v.Ref === 'AWS::AccountId') return ACCOUNT;
  const s = str(v, where);
  return s === TEMPLATE_ACCOUNT ? ACCOUNT : s;
}

/** 参照の置き場所。呼ぶときに作った ARN に置き換える。 */
export interface ArnRef { readonly $ref: string }
const isRef = (v: unknown): v is ArnRef => isObj(v) && typeof v.$ref === 'string';

/** Ref / GetAtt Arn で kinds のどれかを指していれば参照に、そうでなければ文字列に。 */
function arn(v: unknown, where: string, types: ReadonlyMap<string, string>, kinds: readonly string[]): string | ArnRef {
  if (isObj(v) && Object.keys(v).length === 1) {
    const target = typeof v.Ref === 'string' ? v.Ref
      : Array.isArray(v['Fn::GetAtt']) && v['Fn::GetAtt'].length === 2 && v['Fn::GetAtt'][1] === 'Arn' ? v['Fn::GetAtt'][0] : undefined;
    if (typeof target === 'string' && kinds.includes(types.get(target) ?? '')) return { $ref: target };
    if (typeof target === 'string') throw new MapperError(`${where}: reference to ${target} (${types.get(target) ?? 'not in template'}) is not supported`);
  }
  return str(v, where);
}

// ---------------------------------------------------------------- mappers

const COMMON = ['Name', 'Description', 'Tags'];

function common(p: Record<string, any>, where: string, out: Record<string, unknown>): void {
  if (p.Name !== undefined) out.Name = str(p.Name, `${where}.Name`);
  if (p.Description !== undefined) out.Description = str(p.Description, `${where}.Description`);
  if (p.Tags !== undefined) out.Tags = tags(p.Tags, `${where}.Tags`);
}

export function mapRule(props: unknown, where: string): Record<string, unknown> {
  const p = obj(props ?? {}, where);
  only(p, [...COMMON, 'Scope', 'Type', 'ModifierPercentage', 'Service', 'BillingEntity', 'Tiering', 'UsageType', 'Operation'], where);
  const out: Record<string, unknown> = {};
  common(p, where, out);
  for (const k of ['Scope', 'Type', 'Service', 'BillingEntity', 'UsageType', 'Operation']) if (p[k] !== undefined) out[k] = str(p[k], `${where}.${k}`);
  if (p.ModifierPercentage !== undefined) out.ModifierPercentage = num(p.ModifierPercentage, `${where}.ModifierPercentage`);
  if (p.Tiering !== undefined) {
    const w = `${where}.Tiering`;
    const t = obj(p.Tiering, w);
    only(t, ['FreeTier', 'CustomTiers'], w);
    const tier: Record<string, unknown> = {};
    if (t.FreeTier !== undefined) {
      const f = obj(t.FreeTier, `${w}.FreeTier`);
      only(f, ['Activated'], `${w}.FreeTier`);
      tier.FreeTier = f.Activated === undefined ? {} : { Activated: bool(f.Activated, `${w}.FreeTier.Activated`) };
    }
    if (t.CustomTiers !== undefined) {
      tier.CustomTiers = list(t.CustomTiers, `${w}.CustomTiers`).map((c, i) => {
        const cw = `${w}.CustomTiers[${i}]`;
        const o = obj(c, cw);
        only(o, ['BeginRangeInclusive', 'EndRangeExclusive', 'RateValue'], cw);
        const r: Record<string, number> = {};
        for (const k of ['BeginRangeInclusive', 'EndRangeExclusive', 'RateValue']) if (o[k] !== undefined) r[k] = num(o[k], `${cw}.${k}`);
        return r;
      });
    }
    out.Tiering = tier;
  }
  return out;
}

export function mapPlan(props: unknown, where: string, types: ReadonlyMap<string, string>): Record<string, unknown> {
  const p = obj(props ?? {}, where);
  only(p, [...COMMON, 'PricingRuleArns'], where);
  const out: Record<string, unknown> = {};
  common(p, where, out);
  if (p.PricingRuleArns !== undefined) {
    out.PricingRuleArns = list(p.PricingRuleArns, `${where}.PricingRuleArns`).map((x, i) => arn(x, `${where}.PricingRuleArns[${i}]`, types, [RULE]));
  }
  return out;
}

export function mapGroup(props: unknown, where: string, types: ReadonlyMap<string, string>): Record<string, unknown> {
  const p = obj(props ?? {}, where);
  only(p, [...COMMON, 'PrimaryAccountId', 'ComputationPreference', 'AccountGrouping'], where);
  const out: Record<string, unknown> = {};
  common(p, where, out);
  if (p.PrimaryAccountId !== undefined) out.PrimaryAccountId = account(p.PrimaryAccountId, `${where}.PrimaryAccountId`);
  if (p.ComputationPreference !== undefined) {
    const w = `${where}.ComputationPreference`;
    const c = obj(p.ComputationPreference, w);
    only(c, ['PricingPlanArn'], w);
    out.ComputationPreference = c.PricingPlanArn === undefined ? {} : { PricingPlanArn: arn(c.PricingPlanArn, `${w}.PricingPlanArn`, types, [PLAN]) };
  }
  if (p.AccountGrouping !== undefined) {
    const w = `${where}.AccountGrouping`;
    const a = obj(p.AccountGrouping, w);
    only(a, ['LinkedAccountIds', 'AutoAssociate', 'ResponsibilityTransferArn'], w);
    const g: Record<string, unknown> = {};
    if (a.LinkedAccountIds !== undefined) g.LinkedAccountIds = list(a.LinkedAccountIds, `${w}.LinkedAccountIds`).map((x, i) => account(x, `${w}.LinkedAccountIds[${i}]`));
    if (a.AutoAssociate !== undefined) g.AutoAssociate = bool(a.AutoAssociate, `${w}.AutoAssociate`);
    if (a.ResponsibilityTransferArn !== undefined) g.ResponsibilityTransferArn = str(a.ResponsibilityTransferArn, `${w}.ResponsibilityTransferArn`);
    out.AccountGrouping = g;
  }
  return out;
}

function lineItemFilter(v: unknown, where: string): Record<string, unknown> {
  const o = obj(v, where);
  only(o, ['Attribute', 'MatchOption', 'Values', 'AttributeValues'], where);
  const out: Record<string, unknown> = {};
  for (const k of ['Attribute', 'MatchOption']) if (o[k] !== undefined) out[k] = str(o[k], `${where}.${k}`);
  for (const k of ['Values', 'AttributeValues']) if (o[k] !== undefined) out[k] = list(o[k], `${where}.${k}`).map((x, i) => str(x, `${where}.${k}[${i}]`));
  return out;
}

export function mapItem(props: unknown, where: string, types: ReadonlyMap<string, string>): Record<string, unknown> {
  const p = obj(props ?? {}, where);
  only(p, [...COMMON, 'BillingGroupArn', 'BillingPeriodRange', 'CustomLineItemChargeDetails', 'AccountId', 'ComputationRule', 'PresentationDetails'], where);
  const out: Record<string, unknown> = {};
  common(p, where, out);
  if (p.BillingGroupArn !== undefined) out.BillingGroupArn = arn(p.BillingGroupArn, `${where}.BillingGroupArn`, types, [GROUP]);
  if (p.AccountId !== undefined) out.AccountId = account(p.AccountId, `${where}.AccountId`);
  if (p.ComputationRule !== undefined) out.ComputationRule = str(p.ComputationRule, `${where}.ComputationRule`);
  if (p.PresentationDetails !== undefined) {
    const w = `${where}.PresentationDetails`;
    const d = obj(p.PresentationDetails, w);
    only(d, ['Service'], w);
    out.PresentationDetails = d.Service === undefined ? {} : { Service: str(d.Service, `${w}.Service`) };
  }
  if (p.BillingPeriodRange !== undefined) {
    const w = `${where}.BillingPeriodRange`;
    const r = obj(p.BillingPeriodRange, w);
    only(r, ['InclusiveStartBillingPeriod', 'ExclusiveEndBillingPeriod'], w);
    const range: Record<string, string> = {};
    for (const k of ['InclusiveStartBillingPeriod', 'ExclusiveEndBillingPeriod']) if (r[k] !== undefined) range[k] = str(r[k], `${w}.${k}`);
    out.BillingPeriodRange = range;
  }
  if (p.CustomLineItemChargeDetails !== undefined) {
    const w = `${where}.CustomLineItemChargeDetails`;
    const c = obj(p.CustomLineItemChargeDetails, w);
    only(c, ['Flat', 'Percentage', 'Type', 'LineItemFilters'], w);
    const d: Record<string, unknown> = {};
    if (c.Type !== undefined) d.Type = str(c.Type, `${w}.Type`);
    if (c.Flat !== undefined) {
      const f = obj(c.Flat, `${w}.Flat`);
      only(f, ['ChargeValue'], `${w}.Flat`);
      d.Flat = f.ChargeValue === undefined ? {} : { ChargeValue: num(f.ChargeValue, `${w}.Flat.ChargeValue`) };
    }
    if (c.Percentage !== undefined) {
      const pw = `${w}.Percentage`;
      const x = obj(c.Percentage, pw);
      only(x, ['PercentageValue', 'ChildAssociatedResources'], pw);
      const pc: Record<string, unknown> = {};
      if (x.PercentageValue !== undefined) pc.PercentageValue = num(x.PercentageValue, `${pw}.PercentageValue`);
      if (x.ChildAssociatedResources !== undefined) {
        pc.AssociatedValues = list(x.ChildAssociatedResources, `${pw}.ChildAssociatedResources`)
          .map((v, i) => arn(v, `${pw}.ChildAssociatedResources[${i}]`, types, [GROUP, ITEM]));
      }
      d.Percentage = pc;
    }
    if (c.LineItemFilters !== undefined) d.LineItemFilters = list(c.LineItemFilters, `${w}.LineItemFilters`).map((x, i) => lineItemFilter(x, `${w}.LineItemFilters[${i}]`));
    out.ChargeDetails = d;
  }
  return out;
}

// ---------------------------------------------------------------- template -> calls

export interface Call { readonly kind: Kind; readonly logicalId: string; readonly input: Record<string, unknown> }

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

/** 参照の順に並べた Create 呼び出し。同じ種類の中では論理 ID 順。 */
export function toApiInput(template: any): Call[] {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const ids = Object.keys(resources).sort();
  const types = new Map<string, string>();
  for (const id of ids) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, TOP_FIELDS, id);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    if (!(ORDER as readonly string[]).includes(r.Type)) throw new MapperError(`${id}: resource type ${r.Type} is not mapped`);
    types.set(id, r.Type);
  }
  const calls: Call[] = [];
  for (const kind of ORDER) {
    for (const id of ids.filter((x) => types.get(x) === kind)) {
      const where = `${id}.Properties`;
      const props = resources[id].Properties;
      const input = kind === RULE ? mapRule(props, where) : kind === PLAN ? mapPlan(props, where, types)
        : kind === GROUP ? mapGroup(props, where, types) : mapItem(props, where, types);
      calls.push({ kind, logicalId: id, input });
    }
  }
  if (!calls.length) throw new MapperError('no AWS::BillingConductor resource');
  return calls;
}

/** 参照を作った ARN に置き換える（深さ優先）。 */
export function resolveRefs(v: unknown, arns: ReadonlyMap<string, string>): unknown {
  if (isRef(v)) {
    const a = arns.get(v.$ref);
    if (a === undefined) throw new MapperError(`reference to ${v.$ref} before it was created`);
    return a;
  }
  if (Array.isArray(v)) return v.map((x) => resolveRefs(x, arns));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolveRefs(x, arns)]));
  return v;
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, { bc: BillingconductorClient; org: OrganizationsClient; ready?: Promise<void> }>();
function clients(conn: EmulatorConnection) {
  let c = clientCache.get(conn);
  if (!c) {
    c = { bc: new BillingconductorClient(clientConfig(conn)), org: new OrganizationsClient(clientConfig(conn)) };
    const host = new URL(conn.endpoint).hostname;
    localOnly(c.bc, host);
    localOnly(c.org, host);
    clientCache.set(conn, c);
  }
  return c;
}

/** 接続ごとに 1 回: エミュレータのアカウントを組織の管理アカウントにする（Billing Conductor は payer にしか答えない）。 */
function ensureOrganization(conn: EmulatorConnection): Promise<void> {
  const c = clients(conn);
  c.ready ??= (async () => {
    try {
      await c.org.send(new DescribeOrganizationCommand({}));
    } catch (e) {
      if (serviceError(e)?.code !== 'AWSOrganizationsNotInUseException') throw e;
      await c.org.send(new CreateOrganizationCommand({ FeatureSet: 'ALL' }));
    }
  })();
  return c.ready.catch((e) => { c.ready = undefined; throw e; });
}

/** アカウントの状態（エミュレータの組織に居ないアカウント）による拒否。 */
const ACCOUNT_STATE = /not a part of the consolidated billing family|Only payer account is authorized/;

/** 往復で比べる項目（List* の出力に出るもの）。 */
const ECHO: Record<Kind, readonly string[]> = {
  [RULE]: ['Name', 'Description', 'Scope', 'Type', 'ModifierPercentage', 'Service', 'BillingEntity', 'Tiering', 'UsageType', 'Operation'],
  [PLAN]: ['Name', 'Description'],
  [GROUP]: ['Name', 'Description', 'PrimaryAccountId', 'ComputationPreference'],
  [ITEM]: ['Name', 'Description', 'BillingGroupArn', 'AccountId', 'ComputationRule', 'PresentationDetails', 'ChargeDetails'],
};

export function echoed(kind: Kind, sent: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of ECHO[kind]) if (sent[k] !== undefined) out[k] = clone(sent[k]);
  // ListCustomLineItems の Percentage は PercentageValue だけ（AssociatedValues は別の List で返る）
  const pc = (out.ChargeDetails as any)?.Percentage;
  if (isObj(pc)) delete pc.AssociatedValues;
  return out;
}

async function readBack(bc: BillingconductorClient, kind: Kind, arnValue: string): Promise<any> {
  const Filters = { Arns: [arnValue] };
  if (kind === RULE) return (await bc.send(new ListPricingRulesCommand({ Filters }))).PricingRules?.[0];
  if (kind === PLAN) return (await bc.send(new ListPricingPlansCommand({ Filters }))).PricingPlans?.[0];
  if (kind === GROUP) return (await bc.send(new ListBillingGroupsCommand({ Filters }))).BillingGroups?.[0];
  return (await bc.send(new ListCustomLineItemsCommand({ Filters }))).CustomLineItems?.[0];
}


async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let plan: Call[];
  try {
    plan = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  try {
    await ensureOrganization(conn);
  } catch (e) {
    return fail('organization', e);
  }
  const { bc } = clients(conn);
  const cleanup: (() => Promise<unknown>)[] = [];
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (ACCOUNT_STATE.test(se.message)) return { outcome: 'inconclusive', stage: 'account-state', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  try {
    const arns = new Map<string, string>();
    const renamed = new Map<string, string>();
    const created: { call: Call; arn: string; send: Record<string, any> }[] = [];
    for (const c of plan) {
      const send = resolveRefs(clone(c.input), arns) as Record<string, any>;
      // 名前は英字と数字だけ乱数に（長さとほかの文字は残す）。必須なので、無ければ送らない（API が拒む）
      if (typeof send.Name === 'string') {
        if (!renamed.has(send.Name)) renamed.set(send.Name, rerandomize(send.Name));
        send.Name = renamed.get(send.Name);
      }
      let arnValue: string;
      try {
        const cmd = c.kind === RULE ? new CreatePricingRuleCommand(send as any) : c.kind === PLAN ? new CreatePricingPlanCommand(send as any)
          : c.kind === GROUP ? new CreateBillingGroupCommand(send as any) : new CreateCustomLineItemCommand(send as any);
        arnValue = String(((await bc.send(cmd as any)) as any).Arn);
      } catch (e) {
        return reject(e, `create ${c.logicalId}`);
      }
      const del = c.kind === RULE ? () => bc.send(new DeletePricingRuleCommand({ Arn: arnValue }))
        : c.kind === PLAN ? () => bc.send(new DeletePricingPlanCommand({ Arn: arnValue }))
          : c.kind === GROUP ? () => bc.send(new DeleteBillingGroupCommand({ Arn: arnValue }))
            : () => bc.send(new DeleteCustomLineItemCommand({ Arn: arnValue }));
      cleanup.push(del);
      arns.set(c.logicalId, arnValue);
      created.push({ call: c, arn: arnValue, send });
    }
    // 往復
    const mismatches: string[] = [];
    try {
      for (const x of created) {
        const got = await readBack(bc, x.call.kind, x.arn);
        if (!got) { mismatches.push(`${x.call.logicalId}: not listed`); continue; }
        mismatches.push(...subsetMismatches(canonicalJson(echoed(x.call.kind, x.send)), canonicalJson(got), `${x.call.logicalId}.`));
        if (x.call.kind === PLAN && Array.isArray(x.send.PricingRuleArns)) {
          const out = await bc.send(new ListPricingRulesAssociatedToPricingPlanCommand({ PricingPlanArn: x.arn }));
          const gotRules = new Set(out.PricingRuleArns ?? []);
          for (const r of x.send.PricingRuleArns) if (!gotRules.has(r)) mismatches.push(`${x.call.logicalId}.PricingRuleArns: ${r} missing in response`);
        }
        // タグは比べない: エミュレータ 1.0.1111 の ListTagsForResource は、Create の Tags も TagResource の後も
        // 空の答え（Tags 無し）を返す（2026-12-18 実測）。実機は管理アカウントでないので比べられなかった
      }
    } catch (e) {
      return fail('get', e);
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Path = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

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
    if (o[at[i]] === undefined) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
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

/** 今月と先月の請求期間（YYYY-MM、UTC）。カスタム明細は今か前の期間しか受け付けない。 */
export function billingPeriods(now = new Date()): { current: string; previous: string; older: string; next: string } {
  const f = (offset: number) => {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + offset, 1));
    return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
  };
  return { current: f(0), previous: f(-1), older: f(-3), next: f(1) };
}

const ENUMS: Record<string, unknown[]> = {
  Scope: ['GLOBAL', 'SERVICE', 'BILLING_ENTITY', 'SKU', 'global'],
  Type: ['MARKUP', 'DISCOUNT', 'TIERING', 'FEE', 'CREDIT'],
  BillingEntity: ['AWS', 'AWS Marketplace', 'AISPL', 'China (Beijing)'],
  ComputationRule: ['CONSOLIDATED', 'ITEMIZED'],
  Attribute: ['LINE_ITEM_TYPE', 'SERVICE'],
  MatchOption: ['NOT_EQUAL', 'EQUAL'],
};
const NUMBERS: Record<string, number[]> = {
  ModifierPercentage: [0, 100, 100.5, 101, 1000, -1],
  PercentageValue: [0, 100, 10000, 10001, -1],
  ChargeValue: [0, 1000000, 1000001, -1],
  BeginRangeInclusive: [0, 1, -1],
  EndRangeExclusive: [0, 1, 100],
  RateValue: [0, 1, -1],
};

function strings(key: string): string[] {
  const bp = billingPeriods();
  const table: Record<string, string[]> = {
    Name: ['a'.repeat(128), 'a'.repeat(129), 'a b', 'a/b'],
    Service: ['AmazonEC2', 'AWSLambda', 'NotAService', 'a b'],
    UsageType: ['BoxUsage:t3.micro', 'a b'],
    Operation: ['RunInstances', 'a b'],
    InclusiveStartBillingPeriod: [bp.current, bp.previous, bp.older, bp.next],
    ExclusiveEndBillingPeriod: [bp.current, bp.previous, bp.next],
    PrimaryAccountId: ['000000000000', '111111111111'],
  };
  return table[key] ?? [];
}

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, v + 0.5])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    const enums = ENUMS[key];
    const numbers = NUMBERS[key];
    if (typeof v === 'number') for (const n of new Set([...numberSamples(v), ...(numbers ?? [])])) if (n !== v) yield ['number', setAt(base, at, n)];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    for (const s of strings(key)) if (s !== v) yield ['string', setAt(base, at, s)];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
  }
}

function* gDuplicates(base: P): Gen {
  for (const [at, v] of nodes(base)) if (Array.isArray(v) && v.length) yield ['duplication', setAt(base, at, [...v, v[0]])];
}

function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

/** 種類ごとに、pass に無い項目をよくある値で足す（スコープ・種類ごとの組み合わせ）。 */
function* gAdditions(kind: string, props: P): Gen {
  const add = (k: string, v: unknown) => (k in props ? [] : [['added', { ...clone(props), [k]: clone(v) }] as const]);
  if (kind === RULE) {
    yield* add('Service', 'AmazonEC2');
    yield* add('BillingEntity', 'AWS');
    yield* add('UsageType', 'BoxUsage:t3.micro');
    yield* add('Operation', 'RunInstances');
    yield* add('ModifierPercentage', 10);
    yield* add('Tiering', { FreeTier: { Activated: false } });
    for (const tiers of [
      [{ BeginRangeInclusive: 0, EndRangeExclusive: 10, RateValue: 1 }, { BeginRangeInclusive: 10, RateValue: 0.5 }],
      [{ BeginRangeInclusive: 1, RateValue: 1 }],
      [{ BeginRangeInclusive: 0, EndRangeExclusive: 10, RateValue: 1 }, { BeginRangeInclusive: 5, RateValue: 0.5 }],
      [{ BeginRangeInclusive: 0, EndRangeExclusive: 10, RateValue: 1 }],
    ]) yield ['custom-tiers', { ...clone(props), Tiering: { ...(isObj(props.Tiering) ? clone(props.Tiering) : {}), CustomTiers: tiers } }];
  }
  if (kind === GROUP) {
    yield* add('PrimaryAccountId', '000000000000');
    const g = isObj(props.AccountGrouping) ? props.AccountGrouping : {};
    for (const [k, v] of [['AutoAssociate', true], ['LinkedAccountIds', ['000000000000']]] as const) {
      if (!(k in g)) yield ['added', { ...clone(props), AccountGrouping: { ...clone(g), [k]: v } }];
    }
  }
  if (kind === ITEM) {
    const bp = billingPeriods();
    yield* add('AccountId', '000000000000');
    yield* add('ComputationRule', 'ITEMIZED');
    yield* add('PresentationDetails', { Service: 'AmazonEC2' });
    yield* add('BillingPeriodRange', { InclusiveStartBillingPeriod: bp.previous, ExclusiveEndBillingPeriod: bp.current });
    const c = isObj(props.CustomLineItemChargeDetails) ? props.CustomLineItemChargeDetails : {};
    const variants: P[] = [
      { Type: 'FEE', Flat: { ChargeValue: 10 }, Percentage: { PercentageValue: 10 } },
      { Type: 'FEE' },
      { Type: 'CREDIT', Percentage: { PercentageValue: 10 } },
      { Type: 'FEE', Flat: { ChargeValue: 10 }, LineItemFilters: [{ Attribute: 'SERVICE', MatchOption: 'NOT_EQUAL', AttributeValues: ['AmazonEC2'] }] },
      { Type: 'FEE', Percentage: { PercentageValue: 10 }, LineItemFilters: [{ Attribute: 'LINE_ITEM_TYPE', MatchOption: 'NOT_EQUAL', Values: ['SAVINGS_PLAN_NEGATION'] }] },
    ];
    for (const v of variants) if (JSON.stringify(v) !== JSON.stringify(c)) yield ['charge-details', { ...clone(props), CustomLineItemChargeDetails: v }];
  }
  if (!('Tags' in props)) yield ['added', { ...clone(props), Tags: [{ Key: 'k', Value: 'v' }] }];
}

const GENERIC = [gOmission, gValues, gDuplicates];

// ---------------------------------------------------------------- template helpers

const idsOf = (template: any, types: readonly string[]): string[] => Object.keys(template?.Resources ?? {}).sort()
  .filter((id) => types.includes(template.Resources[id]?.Type));

/** 変異の対象: pass と fail でプロパティが違う最初のリソース、無ければ参照の順で最後のもの（ほかを参照する側）。 */
export function targetOf(pass: any, fail?: any): string {
  const ids = ORDER.flatMap((t) => idsOf(pass, [t]));
  if (!ids.length) throw new MapperError('no AWS::BillingConductor resource');
  if (fail) {
    const diff = ids.find((id) => fail.Resources?.[id]?.Type === pass.Resources[id].Type
      && JSON.stringify(fail.Resources[id].Properties ?? {}) !== JSON.stringify(pass.Resources[id].Properties ?? {}));
    if (diff) return diff;
  }
  return ids[ids.length - 1];
}

const propsOf = (template: any, id: string): P => {
  const p = template.Resources?.[id]?.Properties;
  return isObj(p) ? p : {};
};

function withProps(template: any, id: string, props: P): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- family

export const KNOWN_GAPS: KnownGap[] = [];

/**
 * 対象ルール: Billing Conductor のルール。rules/bcm/ には AWS::BCM（BCM Dashboards）のルールも入るので、
 * id の接頭辞で Billing Conductor のリソースを名指すものだけを選ぶ。
 */
export const RULE_ID = /^pf-(billingconductor-|bcm-(pricing-?rule|pricing-?plan|billing-?group|custom-?line-?item)-)/;

export const bcm: ApiFamily = {
  name: 'bcm',
  resourceTypes: [...ORDER],
  selectRules: (ids) => ids.filter((id) => RULE_ID.test(id)).sort(),
  translationLoss: {},
  notApplicable: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail): Iterable<Mutant> {
    void ruleId;
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const id = targetOf(pass, fail);
    const kind = pass.Resources[id].Type;
    const base = clone(propsOf(pass, id));
    if (fail.Resources?.[id]?.Type === kind) for (const [k, p] of gFromFail(base, propsOf(fail, id))) yield [k, withProps(pass, id, p)];
    for (const g of GENERIC) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
    for (const [k, p] of gAdditions(kind, base)) yield [k, withProps(pass, id, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of ORDER.flatMap((t) => idsOf(template, [t]))) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(ORDER.flatMap((t) => idsOf(template, [t])).map((id) => [id, propsOf(template, id)])),
};
