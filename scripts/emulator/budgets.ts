/**
 * emulator-sweep の AWS Budgets ファミリー（AWS::Budgets::Budget / AWS::Budgets::BudgetsAction）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの予算を論理 ID 順に CreateBudget（Budget、
 * NotificationsWithSubscribers、ResourceTags を 1 回で。CloudFormation のハンドラーも 1 回で送る）で作り、
 * そのあと予算アクションを CreateBudgetAction で作る。受理されたら DescribeBudget / DescribeNotificationsForBudget /
 * DescribeBudgetAction で往復を確かめ、アクション、予算の順に消す（予算名はアカウントで一意）。
 *
 * CloudFormation のレジストリスキーマ（aws-budgets-budget.json / aws-budgets-budgetsaction.json）と SDK のモデル
 * （@aws-sdk/client-budgets 3.1193.0）を 2026-12-18 に突き合わせた。Budget の項目名は同じで、形が違うのは:
 *   BudgetLimit.Amount / PlannedBudgetLimits.*.Amount: CloudFormation は数、API は文字列（String(n) で送る）
 *   TimePeriod.Start / End: CloudFormation は文字列、API は日時（ISO 8601 か UNIX 秒。読めなければ MapperError）
 *   BudgetsAction の ActionThreshold {Value, Type} -> {ActionThresholdValue, ActionThresholdType}、
 *   Subscribers[].Type -> SubscriptionType、SsmActionDefinition.Subtype -> ActionSubType
 *   ApprovalModel は API では必須、CloudFormation では任意: 省略時は AUTOMATIC を送る（ハンドラーの既定）。
 * スキーマに無い項目、組み込み関数（下の例外を除く）、Condition、ほかのリソースタイプは MapperError。
 *
 * 例外（代役）:
 *   AWS::SNS::Topic の Ref -> エミュレータのアカウントのトピック ARN の形（エミュレータも AWS も CreateBudget で
 *   トピックの存在を確かめない。AWS は 2026-12-18 に存在しない ARN を受理、エミュレータも同じ）。トピックと
 *   AWS::SNS::TopicPolicy は作らない（KMS キーの検査は配信時にしか起きない）。
 *   AWS::IAM::Role の Ref / GetAtt Arn（ExecutionRoleArn）-> エミュレータの IAM にテンプレートの信頼ポリシーで
 *   ロールを作る（エミュレータの CreateBudgetAction は、ロールが無いか budgets.amazonaws.com を信頼していなければ
 *   AccessDenied を返す。実測）。名前は英字と数字だけ乱数に替える。
 *   AWS::Budgets::Budget の Ref（BudgetsAction.BudgetName）-> その予算の送った名前。
 *   BudgetName が無いか AWS::StackId を含む組み込み関数なら、CloudFormation と同じく名前を生成する。
 *   書かれた BudgetName は英字と数字だけ乱数に替える（rds.ts の rerandomize。長さとほかの文字は残す）。
 *   テンプレートに無い予算名を BudgetsAction が名指ししていれば、最小の予算をその名前で先に作る（アカウントの状態）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  BudgetsClient, CreateBudgetActionCommand, CreateBudgetCommand, DeleteBudgetActionCommand, DeleteBudgetCommand,
  DescribeBudgetActionCommand, DescribeBudgetCommand, DescribeNotificationsForBudgetCommand,
} from '@aws-sdk/client-budgets';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, DeleteRoleCommand, IAMClient } from '@aws-sdk/client-iam';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';
import { rerandomize } from './rds';

// ---------------------------------------------------------------- constants

export const BUDGET = 'AWS::Budgets::Budget';
export const ACTION = 'AWS::Budgets::BudgetsAction';
const TOPIC = 'AWS::SNS::Topic';
const TOPIC_POLICY = 'AWS::SNS::TopicPolicy';
const ROLE = 'AWS::IAM::Role';
const ACCOUNT = '000000000000';
export const topicArn = (id: string) => `arn:aws:sns:us-east-1:${ACCOUNT}:${id}`;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));
const mentionsStackId = (v: unknown): boolean => JSON.stringify(v ?? null).includes('"AWS::StackId"');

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

function strs(v: unknown, where: string): string[] {
  return list(v, where).map((x, i) => str(x, `${where}[${i}]`));
}

/** CloudFormation の Amount（数）-> API の文字列。数の文字列表記はそのまま送る。 */
function amount(v: unknown, where: string): string {
  if (intrinsic(v)) throw new MapperError(`${where}: intrinsic functions are not supported`);
  if (typeof v === 'number') return String(v);
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}

/** TimePeriod の Start / End: ISO 8601 か UNIX 秒。 */
export function date(v: unknown, where: string): Date {
  const s = str(v, where);
  const d = /^\d+$/.test(s) ? new Date(Number(s) * 1000) : new Date(s);
  if (Number.isNaN(d.getTime())) throw new MapperError(`${where}: not a date: ${JSON.stringify(s)}`);
  return d;
}

// ---------------------------------------------------------------- Budget mapper

function spend(v: unknown, where: string): { Amount: string; Unit: string } {
  const o = obj(v, where);
  only(o, ['Amount', 'Unit'], where);
  const out: any = {};
  if (o.Amount !== undefined) out.Amount = amount(o.Amount, `${where}.Amount`);
  if (o.Unit !== undefined) out.Unit = str(o.Unit, `${where}.Unit`);
  return out;
}

const COST_TYPES = ['IncludeSupport', 'IncludeOtherSubscription', 'IncludeTax', 'IncludeSubscription', 'UseBlended', 'IncludeUpfront',
  'IncludeDiscount', 'IncludeCredit', 'IncludeRecurring', 'UseAmortized', 'IncludeRefund'];

function valuesBlock(v: unknown, where: string): Record<string, unknown> {
  const o = obj(v, where);
  only(o, ['Key', 'Values', 'MatchOptions'], where);
  const out: Record<string, unknown> = {};
  if (o.Key !== undefined) out.Key = str(o.Key, `${where}.Key`);
  if (o.Values !== undefined) out.Values = strs(o.Values, `${where}.Values`);
  if (o.MatchOptions !== undefined) out.MatchOptions = strs(o.MatchOptions, `${where}.MatchOptions`);
  return out;
}

export function expression(v: unknown, where: string, depth = 0): Record<string, unknown> {
  if (depth > 8) throw new MapperError(`${where}: expression nested too deep`);
  const o = obj(v, where);
  only(o, ['Not', 'Or', 'And', 'Dimensions', 'CostCategories', 'Tags'], where);
  const out: Record<string, unknown> = {};
  if (o.Not !== undefined) out.Not = expression(o.Not, `${where}.Not`, depth + 1);
  for (const k of ['Or', 'And']) if (o[k] !== undefined) out[k] = list(o[k], `${where}.${k}`).map((x, i) => expression(x, `${where}.${k}[${i}]`, depth + 1));
  for (const k of ['Dimensions', 'CostCategories', 'Tags']) if (o[k] !== undefined) out[k] = valuesBlock(o[k], `${where}.${k}`);
  return out;
}

export function mapBudgetData(v: unknown, where: string): Record<string, unknown> {
  const b = obj(v, where);
  only(b, ['TimePeriod', 'PlannedBudgetLimits', 'CostFilters', 'CostTypes', 'BudgetType', 'Metrics', 'BudgetLimit', 'BillingViewArn',
    'AutoAdjustData', 'TimeUnit', 'FilterExpression', 'BudgetName'], where);
  const out: Record<string, unknown> = {};
  for (const k of ['BudgetType', 'TimeUnit', 'BillingViewArn']) if (b[k] !== undefined) out[k] = str(b[k], `${where}.${k}`);
  if (b.BudgetName !== undefined && !mentionsStackId(b.BudgetName)) out.BudgetName = str(b.BudgetName, `${where}.BudgetName`);
  if (b.BudgetLimit !== undefined) out.BudgetLimit = spend(b.BudgetLimit, `${where}.BudgetLimit`);
  if (b.PlannedBudgetLimits !== undefined) {
    const p = obj(b.PlannedBudgetLimits, `${where}.PlannedBudgetLimits`);
    out.PlannedBudgetLimits = Object.fromEntries(Object.entries(p).map(([k, x]) => [k, spend(x, `${where}.PlannedBudgetLimits.${k}`)]));
  }
  if (b.CostFilters !== undefined) {
    const c = obj(b.CostFilters, `${where}.CostFilters`);
    out.CostFilters = Object.fromEntries(Object.entries(c).map(([k, x]) => [k, strs(x, `${where}.CostFilters.${k}`)]));
  }
  if (b.CostTypes !== undefined) {
    const c = obj(b.CostTypes, `${where}.CostTypes`);
    only(c, COST_TYPES, `${where}.CostTypes`);
    out.CostTypes = Object.fromEntries(Object.entries(c).map(([k, x]) => [k, bool(x, `${where}.CostTypes.${k}`)]));
  }
  if (b.TimePeriod !== undefined) {
    const t = obj(b.TimePeriod, `${where}.TimePeriod`);
    only(t, ['Start', 'End'], `${where}.TimePeriod`);
    const tp: Record<string, Date> = {};
    if (t.Start !== undefined) tp.Start = date(t.Start, `${where}.TimePeriod.Start`);
    if (t.End !== undefined) tp.End = date(t.End, `${where}.TimePeriod.End`);
    out.TimePeriod = tp;
  }
  if (b.Metrics !== undefined) out.Metrics = strs(b.Metrics, `${where}.Metrics`);
  if (b.AutoAdjustData !== undefined) {
    const a = obj(b.AutoAdjustData, `${where}.AutoAdjustData`);
    only(a, ['AutoAdjustType', 'HistoricalOptions'], `${where}.AutoAdjustData`);
    const aa: Record<string, unknown> = {};
    if (a.AutoAdjustType !== undefined) aa.AutoAdjustType = str(a.AutoAdjustType, `${where}.AutoAdjustData.AutoAdjustType`);
    if (a.HistoricalOptions !== undefined) {
      const h = obj(a.HistoricalOptions, `${where}.AutoAdjustData.HistoricalOptions`);
      only(h, ['BudgetAdjustmentPeriod'], `${where}.AutoAdjustData.HistoricalOptions`);
      aa.HistoricalOptions = h.BudgetAdjustmentPeriod === undefined ? {}
        : { BudgetAdjustmentPeriod: num(h.BudgetAdjustmentPeriod, `${where}.AutoAdjustData.HistoricalOptions.BudgetAdjustmentPeriod`) };
    }
    out.AutoAdjustData = aa;
  }
  if (b.FilterExpression !== undefined) out.FilterExpression = expression(b.FilterExpression, `${where}.FilterExpression`);
  return out;
}

/** SNS の Address: トピックの Ref は代役 ARN、それ以外の組み込み関数は MapperError。 */
function address(v: unknown, where: string, topics: ReadonlySet<string>): string {
  if (isObj(v) && Object.keys(v).length === 1 && typeof v.Ref === 'string' && topics.has(v.Ref)) return topicArn(v.Ref);
  // Fn::Sub の擬似パラメータだけの文字列（エミュレータのアカウントとリージョンで埋める）
  if (isObj(v) && Object.keys(v).length === 1 && typeof v['Fn::Sub'] === 'string') {
    const pseudo: Record<string, string> = { 'AWS::Region': 'us-east-1', 'AWS::AccountId': ACCOUNT, 'AWS::Partition': 'aws' };
    return v['Fn::Sub'].replace(/\$\{([^}]+)\}/g, (_m: string, k: string) => {
      if (!(k in pseudo)) throw new MapperError(`${where}: Fn::Sub of \${${k}} is not supported`);
      return pseudo[k];
    });
  }
  return str(v, where);
}

export function mapNotification(v: unknown, where: string, topics: ReadonlySet<string>): Record<string, unknown> {
  const n = obj(v, where);
  only(n, ['Notification', 'Subscribers'], where);
  const out: Record<string, unknown> = {};
  if (n.Notification !== undefined) {
    const x = obj(n.Notification, `${where}.Notification`);
    only(x, ['ComparisonOperator', 'NotificationType', 'Threshold', 'ThresholdType'], `${where}.Notification`);
    const no: Record<string, unknown> = {};
    for (const k of ['NotificationType', 'ComparisonOperator', 'ThresholdType']) if (x[k] !== undefined) no[k] = str(x[k], `${where}.Notification.${k}`);
    if (x.Threshold !== undefined) no.Threshold = num(x.Threshold, `${where}.Notification.Threshold`);
    out.Notification = no;
  }
  if (n.Subscribers !== undefined) {
    out.Subscribers = list(n.Subscribers, `${where}.Subscribers`).map((s, i) => {
      const w = `${where}.Subscribers[${i}]`;
      const o = obj(s, w);
      only(o, ['Address', 'SubscriptionType'], w);
      const r: Record<string, string> = {};
      if (o.SubscriptionType !== undefined) r.SubscriptionType = str(o.SubscriptionType, `${w}.SubscriptionType`);
      if (o.Address !== undefined) r.Address = address(o.Address, `${w}.Address`, topics);
      return r;
    });
  }
  return out;
}

function tags(v: unknown, where: string): { Key: string; Value: string }[] {
  return list(v, where).map((t, i) => {
    const o = obj(t, `${where}[${i}]`);
    only(o, ['Key', 'Value'], `${where}[${i}]`);
    return { Key: str(o.Key, `${where}[${i}].Key`), Value: o.Value === undefined ? '' : str(o.Value, `${where}[${i}].Value`) };
  });
}

// ---------------------------------------------------------------- BudgetsAction mapper

export interface RoleRef { readonly logicalId: string; readonly trust: unknown }

export function mapAction(props: unknown, logicalId: string, budgets: ReadonlySet<string>, roles: ReadonlySet<string>, topics: ReadonlySet<string>):
{ input: Record<string, unknown>; budgetRef?: string; roleRef?: string } {
  const where = `${logicalId}.Properties`;
  const p = obj(props ?? {}, where);
  only(p, ['BudgetName', 'NotificationType', 'ActionType', 'ActionThreshold', 'ExecutionRoleArn', 'ApprovalModel', 'Subscribers', 'Definition', 'ResourceTags'], where);
  const input: Record<string, unknown> = {};
  let budgetRef: string | undefined;
  let roleRef: string | undefined;
  if (p.BudgetName !== undefined) {
    const v = p.BudgetName;
    if (isObj(v) && Object.keys(v).length === 1 && typeof v.Ref === 'string' && budgets.has(v.Ref)) budgetRef = v.Ref;
    else input.BudgetName = str(v, `${where}.BudgetName`);
  }
  for (const k of ['NotificationType', 'ActionType']) if (p[k] !== undefined) input[k] = str(p[k], `${where}.${k}`);
  input.ApprovalModel = p.ApprovalModel === undefined ? 'AUTOMATIC' : str(p.ApprovalModel, `${where}.ApprovalModel`);
  if (p.ActionThreshold !== undefined) {
    const t = obj(p.ActionThreshold, `${where}.ActionThreshold`);
    only(t, ['Value', 'Type'], `${where}.ActionThreshold`);
    const at: Record<string, unknown> = {};
    if (t.Value !== undefined) at.ActionThresholdValue = num(t.Value, `${where}.ActionThreshold.Value`);
    if (t.Type !== undefined) at.ActionThresholdType = str(t.Type, `${where}.ActionThreshold.Type`);
    input.ActionThreshold = at;
  }
  if (p.ExecutionRoleArn !== undefined) {
    const v = p.ExecutionRoleArn;
    const ref = isObj(v) && Object.keys(v).length === 1
      ? (typeof v.Ref === 'string' ? v.Ref : Array.isArray(v['Fn::GetAtt']) && v['Fn::GetAtt'][1] === 'Arn' ? v['Fn::GetAtt'][0] : undefined) : undefined;
    if (ref !== undefined && roles.has(ref)) roleRef = ref;
    else input.ExecutionRoleArn = str(v, `${where}.ExecutionRoleArn`);
  }
  if (p.Subscribers !== undefined) {
    input.Subscribers = list(p.Subscribers, `${where}.Subscribers`).map((s, i) => {
      const w = `${where}.Subscribers[${i}]`;
      const o = obj(s, w);
      only(o, ['Type', 'Address'], w);
      const r: Record<string, string> = {};
      if (o.Type !== undefined) r.SubscriptionType = str(o.Type, `${w}.Type`);
      if (o.Address !== undefined) r.Address = address(o.Address, `${w}.Address`, topics);
      return r;
    });
  }
  if (p.Definition !== undefined) {
    const d = obj(p.Definition, `${where}.Definition`);
    only(d, ['IamActionDefinition', 'ScpActionDefinition', 'SsmActionDefinition'], `${where}.Definition`);
    const def: Record<string, unknown> = {};
    if (d.IamActionDefinition !== undefined) {
      const w = `${where}.Definition.IamActionDefinition`;
      const x = obj(d.IamActionDefinition, w);
      only(x, ['PolicyArn', 'Roles', 'Groups', 'Users'], w);
      const o: Record<string, unknown> = {};
      if (x.PolicyArn !== undefined) o.PolicyArn = str(x.PolicyArn, `${w}.PolicyArn`);
      for (const k of ['Roles', 'Groups', 'Users']) if (x[k] !== undefined) o[k] = strs(x[k], `${w}.${k}`);
      def.IamActionDefinition = o;
    }
    if (d.ScpActionDefinition !== undefined) {
      const w = `${where}.Definition.ScpActionDefinition`;
      const x = obj(d.ScpActionDefinition, w);
      only(x, ['PolicyId', 'TargetIds'], w);
      const o: Record<string, unknown> = {};
      if (x.PolicyId !== undefined) o.PolicyId = str(x.PolicyId, `${w}.PolicyId`);
      if (x.TargetIds !== undefined) o.TargetIds = strs(x.TargetIds, `${w}.TargetIds`);
      def.ScpActionDefinition = o;
    }
    if (d.SsmActionDefinition !== undefined) {
      const w = `${where}.Definition.SsmActionDefinition`;
      const x = obj(d.SsmActionDefinition, w);
      only(x, ['Subtype', 'Region', 'InstanceIds'], w);
      const o: Record<string, unknown> = {};
      if (x.Subtype !== undefined) o.ActionSubType = str(x.Subtype, `${w}.Subtype`);
      if (x.Region !== undefined) o.Region = str(x.Region, `${w}.Region`);
      if (x.InstanceIds !== undefined) o.InstanceIds = strs(x.InstanceIds, `${w}.InstanceIds`);
      def.SsmActionDefinition = o;
    }
    input.Definition = def;
  }
  if (p.ResourceTags !== undefined) input.ResourceTags = tags(p.ResourceTags, `${where}.ResourceTags`);
  return { input, budgetRef, roleRef };
}

// ---------------------------------------------------------------- template -> calls

export interface BudgetCall { readonly logicalId: string; readonly input: Record<string, unknown> }
export interface ActionCall { readonly logicalId: string; readonly input: Record<string, unknown>; readonly budgetRef?: string; readonly roleRef?: string }
export interface Plan {
  readonly roles: RoleRef[];
  readonly budgets: BudgetCall[];
  readonly actions: ActionCall[];
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];
const ROLE_FIELDS = ['AssumeRolePolicyDocument', 'Description', 'ManagedPolicyArns', 'MaxSessionDuration', 'Path', 'Policies', 'RoleName', 'Tags'];
const TOPIC_FIELDS = ['DisplayName', 'KmsMasterKeyId', 'TopicName', 'Tags', 'FifoTopic'];

export function toApiInput(template: any): Plan {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const ids = Object.keys(resources).sort();
  const topics = new Set<string>();
  const roles = new Set<string>();
  const budgetIds = new Set<string>();
  for (const id of ids) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, TOP_FIELDS, id);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const props = r.Properties ?? {};
    if (r.Type === TOPIC) { only(obj(props, `${id}.Properties`), TOPIC_FIELDS, `${id}.Properties`); topics.add(id); } else if (r.Type === TOPIC_POLICY) {
      only(obj(props, `${id}.Properties`), ['PolicyDocument', 'Topics'], `${id}.Properties`);
    } else if (r.Type === ROLE) { only(obj(props, `${id}.Properties`), ROLE_FIELDS, `${id}.Properties`); roles.add(id); } else if (r.Type === BUDGET) {budgetIds.add(id);} else if (r.Type !== ACTION) {throw new MapperError(`${id}: resource type ${r.Type} is not mapped`);}
  }
  const budgets: BudgetCall[] = [];
  for (const id of ids.filter((x) => budgetIds.has(x))) {
    const where = `${id}.Properties`;
    const p = obj(resources[id].Properties ?? {}, where);
    only(p, ['Budget', 'NotificationsWithSubscribers', 'ResourceTags'], where);
    const input: Record<string, unknown> = {};
    if (p.Budget !== undefined) input.Budget = mapBudgetData(p.Budget, `${where}.Budget`);
    if (p.NotificationsWithSubscribers !== undefined) {
      input.NotificationsWithSubscribers = list(p.NotificationsWithSubscribers, `${where}.NotificationsWithSubscribers`)
        .map((n, i) => mapNotification(n, `${where}.NotificationsWithSubscribers[${i}]`, topics));
    }
    if (p.ResourceTags !== undefined) input.ResourceTags = tags(p.ResourceTags, `${where}.ResourceTags`);
    budgets.push({ logicalId: id, input });
  }
  const actions: ActionCall[] = ids.filter((x) => resources[x].Type === ACTION)
    .map((id) => ({ logicalId: id, ...mapAction(resources[id].Properties, id, budgetIds, roles, topics) }));
  if (!budgets.length && !actions.length) throw new MapperError(`no ${BUDGET} or ${ACTION}`);
  const usedRoles = new Set(actions.map((a) => a.roleRef).filter((x): x is string => !!x));
  return {
    roles: [...usedRoles].sort().map((id) => ({ logicalId: id, trust: resources[id].Properties?.AssumeRolePolicyDocument })),
    budgets,
    actions,
  };
}

// ---------------------------------------------------------------- round trip

const num0 = (x: unknown) => (typeof x === 'string' && /^-?\d+(\.\d+)?$/.test(x) ? Number(x) : x);

/** 送った Budget の葉が DescribeBudget に同じ値で戻るか。金額は数として、日時は秒まで比べる。 */
export function budgetMismatches(sent: unknown, got: unknown, at = ''): string[] {
  const c = (x: unknown) => JSON.stringify(canonicalJson(x));
  if (sent instanceof Date) {
    const g = got instanceof Date ? got : typeof got === 'string' ? new Date(got) : undefined;
    return g && Math.floor(g.getTime() / 1000) === Math.floor(sent.getTime() / 1000) ? [] : [`${at.slice(0, -1)}: submitted ${c(sent)} != returned ${c(got)}`];
  }
  if (isObj(sent)) {
    if (!isObj(got)) return [`${at.slice(0, -1)}: missing in response`];
    return Object.entries(sent).flatMap(([k, v]) => (got[k] === undefined ? [`${at}${k}: missing in response`] : budgetMismatches(v, got[k], `${at}${k}.`)));
  }
  if (Array.isArray(sent)) {
    if (!Array.isArray(got) || got.length !== sent.length) return [`${at.slice(0, -1)}: list ${c(sent)} != ${c(got)}`];
    return sent.flatMap((x, i) => budgetMismatches(x, got[i], `${at}[${i}].`));
  }
  return num0(sent) === num0(got) ? [] : [`${at.slice(0, -1)}: submitted ${c(sent)} != returned ${c(got)}`];
}

/** 通知は集合として比べる（ThresholdType の省略は PERCENTAGE）。 */
export function notificationKey(n: any): string {
  return JSON.stringify([n?.NotificationType, n?.ComparisonOperator, Number(n?.Threshold), n?.ThresholdType ?? 'PERCENTAGE']);
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, { budgets: BudgetsClient; iam: IAMClient }>();
function clients(conn: EmulatorConnection) {
  let c = clientCache.get(conn);
  if (!c) {
    c = { budgets: new BudgetsClient(clientConfig(conn)), iam: new IAMClient(clientConfig(conn)) };
    const host = new URL(conn.endpoint).hostname;
    localOnly(c.budgets, host);
    localOnly(c.iam, host);
    clientCache.set(conn, c);
  }
  return c;
}

const genName = () => `cdkpf-${randomBytes(6).toString('hex')}`;

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let plan: Plan;
  try {
    plan = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { budgets: bc, iam } = clients(conn);
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  try {
    // 名前: 生成（省略・StackId）か、書かれた名前の英字と数字だけ乱数に
    const renamed = new Map<string, string>();
    const rename = (n: string) => { if (!renamed.has(n)) renamed.set(n, rerandomize(n)); return renamed.get(n)!; };
    const budgetName = new Map<string, string>();
    const created: { call: BudgetCall; name: string; send: Record<string, unknown> }[] = [];
    for (const b of plan.budgets) {
      const send = clone(b.input) as any;
      // clone は Date を文字列にするので TimePeriod は元から写す
      if (isObj((b.input as any).Budget?.TimePeriod)) send.Budget.TimePeriod = { ...(b.input as any).Budget.TimePeriod };
      send.Budget = send.Budget ?? {};
      send.Budget.BudgetName = typeof send.Budget.BudgetName === 'string' ? rename(send.Budget.BudgetName) : genName();
      try {
        await bc.send(new CreateBudgetCommand({ AccountId: ACCOUNT, ...send }));
      } catch (e) {
        return reject(e, `create ${b.logicalId}`);
      }
      const name = send.Budget.BudgetName;
      cleanup.push(() => bc.send(new DeleteBudgetCommand({ AccountId: ACCOUNT, BudgetName: name })));
      budgetName.set(b.logicalId, name);
      created.push({ call: b, name, send });
    }
    // 予算アクション: ロール（テンプレートの信頼ポリシー）と、テンプレートの外の予算（アカウントの状態）を先に
    const roleArn = new Map<string, string>();
    for (const r of plan.roles) {
      const name = genName();
      try {
        const doc = typeof r.trust === 'string' ? r.trust : JSON.stringify(r.trust ?? {});
        const out = await iam.send(new CreateRoleCommand({ RoleName: name, AssumeRolePolicyDocument: doc }));
        roleArn.set(r.logicalId, String(out.Role?.Arn));
        cleanup.push(() => iam.send(new DeleteRoleCommand({ RoleName: name })));
      } catch (e) {
        return fail(`create role ${r.logicalId}`, e);
      }
    }
    const createdActions: { call: ActionCall; budget: string; id: string; send: Record<string, unknown> }[] = [];
    for (const a of plan.actions) {
      const send = clone(a.input) as any;
      if (a.budgetRef) send.BudgetName = budgetName.get(a.budgetRef);
      else if (typeof send.BudgetName === 'string' && !renamed.has(send.BudgetName)) {
        const name = rename(send.BudgetName);
        try {
          await bc.send(new CreateBudgetCommand({ AccountId: ACCOUNT, Budget: { BudgetName: name, BudgetType: 'COST', TimeUnit: 'MONTHLY', BudgetLimit: { Amount: '1000', Unit: 'USD' } } }));
          cleanup.push(() => bc.send(new DeleteBudgetCommand({ AccountId: ACCOUNT, BudgetName: name })));
        } catch (e) {
          return fail(`create account budget ${name}`, e);
        }
        send.BudgetName = name;
      } else if (typeof send.BudgetName === 'string') send.BudgetName = rename(send.BudgetName);
      if (a.roleRef) send.ExecutionRoleArn = roleArn.get(a.roleRef);
      let id: string;
      try {
        id = String((await bc.send(new CreateBudgetActionCommand({ AccountId: ACCOUNT, ...send }))).ActionId);
      } catch (e) {
        return reject(e, `create ${a.logicalId}`);
      }
      const budget = String(send.BudgetName);
      cleanup.push(() => bc.send(new DeleteBudgetActionCommand({ AccountId: ACCOUNT, BudgetName: budget, ActionId: id })));
      createdActions.push({ call: a, budget, id, send });
    }
    // 往復
    const mismatches: string[] = [];
    try {
      for (const x of created) {
        const got = (await bc.send(new DescribeBudgetCommand({ AccountId: ACCOUNT, BudgetName: x.name }))).Budget;
        mismatches.push(...budgetMismatches(x.send.Budget, got, `${x.call.logicalId}.Budget.`));
        const sentN = ((x.send.NotificationsWithSubscribers ?? []) as any[]).map((n) => notificationKey(n.Notification));
        if (sentN.length) {
          const gotN = ((await bc.send(new DescribeNotificationsForBudgetCommand({ AccountId: ACCOUNT, BudgetName: x.name }))).Notifications ?? []).map(notificationKey);
          for (const k of sentN) if (!gotN.includes(k)) mismatches.push(`${x.call.logicalId}.Notifications: ${k} missing in response`);
        }
      }
      for (const x of createdActions) {
        const got = (await bc.send(new DescribeBudgetActionCommand({ AccountId: ACCOUNT, BudgetName: x.budget, ActionId: x.id }))).Action;
        const { BudgetName: _b, ResourceTags: _t, ...sent } = x.send;
        mismatches.push(...budgetMismatches(sent, got, `${x.call.logicalId}.`));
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

const ENUMS: Record<string, unknown[]> = {
  BudgetType: ['COST', 'USAGE', 'RI_UTILIZATION', 'RI_COVERAGE', 'SAVINGS_PLANS_UTILIZATION', 'SAVINGS_PLANS_COVERAGE', 'SPEND_LIMIT', 'cost'],
  TimeUnit: ['DAILY', 'WEEKLY', 'MONTHLY', 'QUARTERLY', 'ANNUALLY', 'CUSTOM', 'monthly'],
  NotificationType: ['ACTUAL', 'FORECASTED', 'actual'],
  ComparisonOperator: ['GREATER_THAN', 'LESS_THAN', 'EQUAL_TO', 'GT'],
  ThresholdType: ['PERCENTAGE', 'ABSOLUTE_VALUE', 'FORECASTED_BREACH_IN_DAYS', 'percentage'],
  SubscriptionType: ['SNS', 'EMAIL', 'MANAGED_NOTIFICATION', 'SMS'],
  AutoAdjustType: ['HISTORICAL', 'FORECAST', 'forecast'],
  Unit: ['USD', 'PERCENTAGE', 'EUR', 'GB'],
  ActionType: ['APPLY_IAM_POLICY', 'APPLY_SCP_POLICY', 'RUN_SSM_DOCUMENTS'],
  ApprovalModel: ['AUTOMATIC', 'MANUAL', 'manual'],
  Type: ['PERCENTAGE', 'ABSOLUTE_VALUE', 'SNS', 'EMAIL'],
};
const NUMBERS: Record<string, number[]> = {
  Amount: [0, 0.01, 1, 100, -1],
  Threshold: [0, 0.5, 100, 1000, 1000.5],
  BudgetAdjustmentPeriod: [0, 1, 4, 5, 12, 13, 60, 61],
  Value: [0, 1, 100, 101],
};
const STRINGS: Record<string, string[]> = {
  BudgetName: ['a'.repeat(100), 'a'.repeat(101), 'a:b', 'a\\b', 'a b', 'a/action/b', 'テスト'],
  Address: ['notanemail', 'arn:aws:sns:us-east-1:000000000000:other', 'arn:aws:sns:eu-west-1:000000000000:t', 'nottopic'],
  Start: ['2027-01-01T00:00:00Z', '2030-01-01T00:00:00Z', '1735689600'],
  End: ['2027-01-01T00:00:00Z', '2087-06-15T00:00:00Z', '2020-01-01T00:00:00Z'],
};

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
    const strings = STRINGS[key];
    if (typeof v === 'number') for (const n of new Set([...numberSamples(v), ...(numbers ?? [])])) if (n !== v) yield ['number', setAt(base, at, n)];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (strings) for (const s of strings) if (s !== v) yield ['string', setAt(base, at, s)];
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

/** 予算に項目を足す（pass に無いものを、よくある値で）。 */
const BUDGET_ADDITIONS: Readonly<Record<string, unknown>> = {
  CostTypes: { UseBlended: true },
  TimePeriod: { Start: '2027-01-01T00:00:00Z', End: '2028-01-01T00:00:00Z' },
  AutoAdjustData: { AutoAdjustType: 'HISTORICAL', HistoricalOptions: { BudgetAdjustmentPeriod: 3 } },
  PlannedBudgetLimits: { 1798761600: { Amount: 100, Unit: 'USD' } },
  CostFilters: { Service: ['Amazon Elastic Compute Cloud - Compute'] },
  BudgetLimit: { Amount: 100, Unit: 'USD' },
};

function* gBudgetAdditions(props: P): Gen {
  const b = isObj(props.Budget) ? props.Budget : undefined;
  if (b) {
    for (const [k, v] of Object.entries(BUDGET_ADDITIONS)) if (!(k in b)) yield ['added', setAt(props, ['Budget', k], v)];
    for (const ct of [{ UseBlended: true, UseAmortized: true }, { UseBlended: true, IncludeDiscount: true }, { UseAmortized: true }]) {
      yield ['cost-types', setAt(props, ['Budget', 'CostTypes'], ct)];
    }
    for (const [tu, n] of [['DAILY', 61], ['MONTHLY', 13], ['QUARTERLY', 5], ['ANNUALLY', 2], ['DAILY', 60], ['ANNUALLY', 1]] as const) {
      const w = clone(props);
      delete w.Budget.BudgetLimit;
      w.Budget.TimeUnit = tu;
      w.Budget.AutoAdjustData = { AutoAdjustType: 'HISTORICAL', HistoricalOptions: { BudgetAdjustmentPeriod: n } };
      yield ['historical-period', w];
    }
    for (const bt of ['RI_UTILIZATION', 'SAVINGS_PLANS_UTILIZATION', 'SAVINGS_PLANS_COVERAGE']) {
      for (const limit of [{ Amount: 100, Unit: 'PERCENTAGE' }, { Amount: 80, Unit: 'PERCENTAGE' }, { Amount: 100, Unit: 'USD' }]) {
        const w = clone(props); w.Budget.BudgetType = bt; w.Budget.BudgetLimit = limit; yield ['utilization-limit', w];
      }
    }
  }
  const notif = { Notification: { NotificationType: 'ACTUAL', ComparisonOperator: 'GREATER_THAN', Threshold: 80 }, Subscribers: [{ SubscriptionType: 'SNS', Address: 'arn:aws:sns:us-east-1:000000000000:t' }] };
  if (!('NotificationsWithSubscribers' in props)) yield ['added', { ...clone(props), NotificationsWithSubscribers: [notif] }];
  const ns: any[] = Array.isArray(props.NotificationsWithSubscribers) ? props.NotificationsWithSubscribers : [];
  if (ns.length) {
    const first = ns[0];
    if (isObj(first) && Array.isArray(first.Subscribers)) {
      const w = clone(props);
      w.NotificationsWithSubscribers[0].Subscribers.push({ SubscriptionType: 'SNS', Address: 'arn:aws:sns:us-east-1:000000000000:second' });
      yield ['second-sns', w];
    }
    { const w = clone(props); w.NotificationsWithSubscribers[0].Notification = { ...w.NotificationsWithSubscribers[0].Notification, NotificationType: 'FORECASTED' }; yield ['forecasted', w]; }
  }
  if (!('ResourceTags' in props)) yield ['added', { ...clone(props), ResourceTags: [{ Key: 'k', Value: 'v' }] }];
}

const GENERIC = [gOmission, gValues, gDuplicates];

// ---------------------------------------------------------------- template helpers

const idsOf = (template: any, type: string): string[] => Object.keys(template?.Resources ?? {}).sort()
  .filter((id) => template.Resources[id]?.Type === type);

/** 変異の対象: pass と fail でプロパティが違う最初の予算か予算アクション、無ければ論理 ID 順で最初のもの。 */
export function targetOf(pass: any, fail?: any): string {
  const ids = [...idsOf(pass, BUDGET), ...idsOf(pass, ACTION)];
  if (!ids.length) throw new MapperError(`no ${BUDGET} or ${ACTION}`);
  if (fail) {
    const diff = ids.find((id) => fail.Resources?.[id]?.Type === pass.Resources[id].Type
      && JSON.stringify(fail.Resources[id].Properties ?? {}) !== JSON.stringify(pass.Resources[id].Properties ?? {}));
    if (diff) return diff;
  }
  return ids[0];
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

const LIMIT_KEYS = ['BudgetLimit', 'PlannedBudgetLimits', 'AutoAdjustData'];

export const KNOWN_GAPS: KnownGap[] = [{
  id: 'limit-and-auto-adjust-tolerated',
  why: 'CreateBudget refuses a budget with more than one of BudgetLimit, PlannedBudgetLimits and AutoAdjustData, but the CloudFormation handler deploys it',
  evidence: 'api-probe 2026-12-18 us-east-1: BudgetLimit 100 USD with AutoAdjustData HISTORICAL -> InvalidParameterException "Unable to create/update budget - please provide only one of the followings: Budget Limit/ Planned Budget Limit/ Auto Adjust Data"; bench 2026-12-18 us-east-1 (bench/verify-rule.sh of the dropped candidate pf-budgets-limit-exclusive): BudgetLimit 1000 USD with AutoAdjustData FORECAST through CloudFormation -> CREATE_COMPLETE',
  matches: (apiInput, emu) => {
    const plan = apiInput as any;
    const two = (plan?.budgets ?? []).some((b: any) => LIMIT_KEYS.filter((k) => b?.input?.Budget?.[k] !== undefined).length > 1);
    return two && /only one of the followings/.test(emu.errorMessage ?? '');
  },
}];

export const budgets: ApiFamily = {
  name: 'budgets',
  resourceTypes: [BUDGET, ACTION, TOPIC, TOPIC_POLICY, ROLE],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-budgets-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-budgets-notification-sns-aws-managed-key': 'the failure is a notification that is never delivered, after spend crosses the threshold; CreateBudget accepts the subscriber (AWS and emulator)',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail): Iterable<Mutant> {
    void ruleId;
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const id = targetOf(pass, fail);
    const base = clone(propsOf(pass, id));
    if (fail.Resources?.[id]?.Type === pass.Resources[id].Type) for (const [k, p] of gFromFail(base, propsOf(fail, id))) yield [k, withProps(pass, id, p)];
    for (const g of GENERIC) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
    if (pass.Resources[id].Type === BUDGET) for (const [k, p] of gBudgetAdditions(base)) yield [k, withProps(pass, id, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of [...idsOf(template, BUDGET), ...idsOf(template, ACTION)]) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries([...idsOf(template, BUDGET), ...idsOf(template, ACTION)].map((id) => [id, propsOf(template, id)])),
};
