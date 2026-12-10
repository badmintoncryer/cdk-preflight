/**
 * emulator-sweep の CloudWatch Logs ファミリー
 * （AWS::Logs::LogGroup -> CreateLogGroup ほか、AWS::Logs::MetricFilter -> PutMetricFilter、
 *   AWS::Logs::SubscriptionFilter -> PutSubscriptionFilter。往復は DescribeLogGroups / DescribeMetricFilters /
 *   DescribeSubscriptionFilters ほか）。
 *
 * ロググループ 1 つは次の API 呼び出しの列になる（CloudFormation のハンドラと同じ分け方）:
 *   CreateLogGroup{logGroupName, kmsKeyId, tags, logGroupClass, deletionProtectionEnabled}
 *   -> PutRetentionPolicy{retentionInDays}（RetentionInDays があれば）
 *   -> PutDataProtectionPolicy{policyDocument = JSON}（DataProtectionPolicy があれば）
 *   -> PutIndexPolicy{policyDocument = JSON}（FieldIndexPolicies の要素。スキーマが「今は 1 つだけ」と書くので 2 つ以上は MapperError）
 *   -> PutResourcePolicy{resourceArn, policyDocument}（ResourcePolicyDocument があれば）
 *   -> PutBearerTokenAuthentication（BearerTokenAuthenticationEnabled があれば）
 * そのあとメトリクスフィルターとサブスクリプションフィルターをテンプレート順に。どれか 1 つでも拒否されれば拒否。
 *
 * マッパーは「知っている項目だけを通す」。知らない項目・知らないリソースタイプ・解決できない組み込み関数は MapperError。
 *   - CloudFormation の Tags / Dimensions（{Key, Value} のリスト）は API ではマップ。同じキーが 2 回あれば表せないので MapperError。
 *   - 名前が無いロググループ / フィルターには `cdkpf-<LogicalId>` を付ける（CloudFormation は乱数入りの名前を付ける。
 *     名前の形を判定するルールは名前を書いたテンプレートで試すので、決定的な名前にして変異体の重複排除を効かせる）。
 *   - Ref / Fn::GetAtt: ロググループ（名前 / ARN `...:log-group:<name>:*`）、IAM ロール、Lambda 関数、Kinesis ストリーム、
 *     疑似パラメータ（エミュレータのアカウント・リージョン）。Fn::Sub は ${AWS::...}、${Logical}、${Logical.Attr}。
 *
 * サブスクリプションの送り先は、テンプレートが定義する（または ARN で指す）ものを先に作る。エミュレータは本物と同じく
 * 送り先に試しのメッセージを送るので、送り先が無い・権限が無いと拒否される。CloudFormation のテンプレートは送り先を
 * 別のアカウント（123456789012）の ARN で書くことが多いので、呼び出しの直前に次のように「ローカル化」する
 * （API 入力としての重複排除・JSONL にはテンプレートの値のまま残す）:
 *   - arn:aws:{lambda|kinesis|firehose}:us-east-1:<12 桁>:<関数|stream/|deliverystream/><名前> -> エミュレータのアカウントの同名の資源を
 *     作って（接続ごとに 1 回）その ARN に置き換える。Lambda には logs.amazonaws.com からの呼び出し許可を必ず付ける。
 *   - arn:aws:iam::<12 桁>:role/<名前> と、テンプレート内の IAM ロール -> logs / firehose が引き受けられて
 *     kinesis:* / firehose:* / s3:* を許す共通の配信ロール 1 つに置き換える。
 *   - それ以外の形（SNS、別リージョン、壊れた ARN など）はそのまま送ってエミュレータに判定させる。
 * つまり「権限が足りない」「送り先が無い」はこのファミリーでは測らない（それを判定するルールは対象に無い）。
 * テンプレート内の AWS::Lambda::Permission と IAM ロールの中身は項目の検査だけして送らない（上の通り常に足りる形にする）。
 *
 * 作ったロググループ（とプレースホルダー）は最後に消す（削除保護は先に外す）。送り先の資源は接続ごとに使い回す。
 */
import * as fs from 'fs';
import * as path from 'path';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CloudWatchLogsClient,
  CreateLogGroupCommand,
  DeleteLogGroupCommand,
  DescribeIndexPoliciesCommand,
  DescribeLogGroupsCommand,
  DescribeMetricFiltersCommand,
  DescribeSubscriptionFiltersCommand,
  GetDataProtectionPolicyCommand,
  ListTagsForResourceCommand,
  PutBearerTokenAuthenticationCommand,
  PutDataProtectionPolicyCommand,
  PutIndexPolicyCommand,
  PutLogGroupDeletionProtectionCommand,
  PutMetricFilterCommand,
  PutResourcePolicyCommand,
  PutRetentionPolicyCommand,
  PutSubscriptionFilterCommand,
} from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateDeliveryStreamCommand, DescribeDeliveryStreamCommand, FirehoseClient } from '@aws-sdk/client-firehose';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, IAMClient, PutRolePolicyCommand } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateStreamCommand, DescribeStreamSummaryCommand, KinesisClient } from '@aws-sdk/client-kinesis';
// eslint-disable-next-line import/no-extraneous-dependencies
import { AddPermissionCommand, CreateFunctionCommand, LambdaClient } from '@aws-sdk/client-lambda';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateBucketCommand, S3Client } from '@aws-sdk/client-s3';
// Kinesis の既定は HTTP/2 のハンドラで、エミュレータは ALPN で h2 を返さない（実測: "tlsv1 alert no application protocol"）。
// HTTP/1.1 のハンドラを明示する（@smithy/node-http-handler は SDK と一緒に入る）。
// eslint-disable-next-line import/no-extraneous-dependencies
import { NodeHttpHandler } from '@smithy/node-http-handler';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as YAML from 'yaml';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

export const LOG_GROUP = 'AWS::Logs::LogGroup';
export const METRIC_FILTER = 'AWS::Logs::MetricFilter';
export const SUBSCRIPTION_FILTER = 'AWS::Logs::SubscriptionFilter';
const ROLE = 'AWS::IAM::Role';
const FUNCTION = 'AWS::Lambda::Function';
const PERMISSION = 'AWS::Lambda::Permission';
const STREAM = 'AWS::Kinesis::Stream';
const LOGS_TYPES = [LOG_GROUP, METRIC_FILTER, SUBSCRIPTION_FILTER];
/** エミュレータのアカウントとリージョン（実測 1.0.1111）。 */
export const EMULATOR_ACCOUNT = '000000000000';
export const EMULATOR_REGION = 'us-east-1';
/** サブスクリプションの配信ロール（logs と firehose が引き受け、kinesis / firehose / s3 に書ける）。 */
export const DELIVERY_ROLE = 'cdkpf-logs-delivery';
export const DELIVERY_ROLE_ARN = `arn:aws:iam::${EMULATOR_ACCOUNT}:role/${DELIVERY_ROLE}`;

// ---------------------------------------------------------------- mapper

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

interface Ctx {
  readonly groups: Record<string, string>;
  readonly roles: Set<string>;
  readonly functions: Record<string, string>;
  readonly streams: Record<string, string>;
}

export const logGroupArn = (name: string) => `arn:aws:logs:${EMULATOR_REGION}:${EMULATOR_ACCOUNT}:log-group:${name}:*`;
const functionArn = (name: string) => `arn:aws:lambda:${EMULATOR_REGION}:${EMULATOR_ACCOUNT}:function:${name}`;
const streamArn = (name: string) => `arn:aws:kinesis:${EMULATOR_REGION}:${EMULATOR_ACCOUNT}:stream/${name}`;

const PSEUDO: Record<string, string> = {
  'AWS::Region': EMULATOR_REGION,
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

function ref(ctx: Ctx, target: unknown, where: string): string {
  if (typeof target !== 'string') throw new MapperError(`${where}: Ref target is not a string`);
  if (target in PSEUDO) return PSEUDO[target];
  if (target in ctx.groups) return ctx.groups[target];
  if (ctx.roles.has(target)) return DELIVERY_ROLE;
  if (target in ctx.functions) return ctx.functions[target];
  if (target in ctx.streams) return ctx.streams[target];
  throw new MapperError(`${where}: unsupported Ref ${target}`);
}

function getAtt(ctx: Ctx, id: unknown, attr: unknown, where: string): string {
  if (typeof id === 'string' && attr === 'Arn') {
    if (id in ctx.groups) return logGroupArn(ctx.groups[id]);
    if (ctx.roles.has(id)) return DELIVERY_ROLE_ARN;
    if (id in ctx.functions) return functionArn(ctx.functions[id]);
    if (id in ctx.streams) return streamArn(ctx.streams[id]);
  }
  throw new MapperError(`${where}: unsupported Fn::GetAtt ${JSON.stringify([id, attr])}`);
}

/** 1 キーの組み込み関数なら解決した文字列、そうでなければ undefined。 */
function intrinsic(ctx: Ctx, v: Record<string, any>, where: string): string | undefined {
  if (Object.keys(v).length !== 1) return undefined;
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
  if (Object.keys(v)[0].startsWith('Fn::')) throw new MapperError(`${where}: unsupported intrinsic ${Object.keys(v)[0]}`);
  return undefined;
}

function str(ctx: Ctx, v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (isObj(v)) {
    const r = intrinsic(ctx, v, where);
    if (r !== undefined) return r;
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

function strList(ctx: Ctx, v: unknown, where: string): string[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((x, i) => str(ctx, x, `${where}[${i}]`));
}

/** {Key, Value} のリスト -> マップ。同じキーが 2 回あれば API では表せない。 */
function keyValueMap(ctx: Ctx, v: unknown, where: string): Record<string, string> {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  const out: Record<string, string> = {};
  for (const [i, kv] of v.entries()) {
    const w = `${where}[${i}]`;
    if (!isObj(kv)) throw new MapperError(`${w}: not an object`);
    only(kv, ['Key', 'Value'], w);
    const k = str(ctx, kv.Key, `${w}.Key`);
    if (k in out) throw new MapperError(`${w}: duplicate key ${JSON.stringify(k)} cannot be expressed as an API map`);
    out[k] = str(ctx, kv.Value, `${w}.Value`);
  }
  return out;
}

/** ポリシー文書（JSON オブジェクト）。中の組み込み関数は解決する。 */
function doc(ctx: Ctx, v: unknown, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => doc(ctx, x, `${where}[${i}]`));
  if (isObj(v)) {
    const r = intrinsic(ctx, v, where);
    if (r !== undefined) return r;
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, doc(ctx, x, `${where}.${k}`)]));
  }
  return v;
}

function policyJson(ctx: Ctx, v: unknown, where: string): string {
  if (!isObj(v)) throw new MapperError(`${where}: not a JSON object`);
  return JSON.stringify(doc(ctx, v, where));
}

export type LogsApi = 'CreateLogGroup' | 'PutRetentionPolicy' | 'PutDataProtectionPolicy' | 'PutIndexPolicy' | 'PutResourcePolicy'
| 'PutBearerTokenAuthentication' | 'PutMetricFilter' | 'PutSubscriptionFilter';

export interface LogsCall {
  readonly logicalId: string;
  readonly api: LogsApi;
  readonly input: Record<string, any>;
}

const LOG_GROUP_FIELDS = ['BearerTokenAuthenticationEnabled', 'DataProtectionPolicy', 'DeletionProtectionEnabled', 'FieldIndexPolicies',
  'KmsKeyId', 'LogGroupClass', 'LogGroupName', 'ResourcePolicyDocument', 'RetentionInDays', 'Tags'];
const METRIC_FILTER_FIELDS = ['ApplyOnTransformedLogs', 'EmitSystemFieldDimensions', 'FieldSelectionCriteria', 'FilterName', 'FilterPattern',
  'LogGroupName', 'MetricTransformations'];
const TRANSFORMATION_FIELDS = ['DefaultValue', 'Dimensions', 'MetricName', 'MetricNamespace', 'MetricValue', 'Unit'];
const SUBSCRIPTION_FILTER_FIELDS = ['ApplyOnTransformedLogs', 'DestinationArn', 'Distribution', 'EmitSystemFields', 'FieldSelectionCriteria',
  'FilterName', 'FilterPattern', 'LogGroupName', 'RoleArn'];
/** 送らない（常に足りる形にする）支援リソースで、項目の検査だけするもの。 */
const SUPPORT_FIELDS: Record<string, string[]> = {
  [ROLE]: ['AssumeRolePolicyDocument', 'Description', 'ManagedPolicyArns', 'MaxSessionDuration', 'Path', 'PermissionsBoundary', 'Policies', 'RoleName', 'Tags'],
  [FUNCTION]: ['Architectures', 'Code', 'Description', 'Environment', 'FunctionName', 'Handler', 'MemorySize', 'Role', 'Runtime', 'Tags', 'Timeout'],
  [PERMISSION]: ['Action', 'FunctionName', 'Principal', 'SourceAccount', 'SourceArn'],
  [STREAM]: ['Name', 'RetentionPeriodHours', 'ShardCount', 'StreamModeDetails', 'Tags'],
};

function logGroupCalls(ctx: Ctx, id: string, p: Record<string, any>): LogsCall[] {
  only(p, LOG_GROUP_FIELDS, id);
  const name = ctx.groups[id];
  const create: Record<string, any> = { logGroupName: name };
  if (p.KmsKeyId !== undefined) create.kmsKeyId = str(ctx, p.KmsKeyId, `${id}.KmsKeyId`);
  if (p.Tags !== undefined) create.tags = keyValueMap(ctx, p.Tags, `${id}.Tags`);
  if (p.LogGroupClass !== undefined) create.logGroupClass = str(ctx, p.LogGroupClass, `${id}.LogGroupClass`);
  if (p.DeletionProtectionEnabled !== undefined) create.deletionProtectionEnabled = bool(p.DeletionProtectionEnabled, `${id}.DeletionProtectionEnabled`);
  const calls: LogsCall[] = [{ logicalId: id, api: 'CreateLogGroup', input: create }];
  if (p.RetentionInDays !== undefined) {
    calls.push({ logicalId: id, api: 'PutRetentionPolicy', input: { logGroupName: name, retentionInDays: num(p.RetentionInDays, `${id}.RetentionInDays`, true) } });
  }
  if (p.DataProtectionPolicy !== undefined) {
    calls.push({ logicalId: id, api: 'PutDataProtectionPolicy', input: { logGroupIdentifier: name, policyDocument: policyJson(ctx, p.DataProtectionPolicy, `${id}.DataProtectionPolicy`) } });
  }
  if (p.FieldIndexPolicies !== undefined) {
    const fip = p.FieldIndexPolicies;
    if (!Array.isArray(fip)) throw new MapperError(`${id}.FieldIndexPolicies: not a list`);
    if (fip.length > 1) throw new MapperError(`${id}.FieldIndexPolicies: more than one policy (the schema supports only one; the handler's mapping is unknown)`);
    for (const [i, f] of fip.entries()) {
      calls.push({ logicalId: id, api: 'PutIndexPolicy', input: { logGroupIdentifier: name, policyDocument: policyJson(ctx, f, `${id}.FieldIndexPolicies[${i}]`) } });
    }
  }
  if (p.ResourcePolicyDocument !== undefined) {
    calls.push({
      logicalId: id,
      api: 'PutResourcePolicy',
      input: { resourceArn: logGroupArn(name).replace(/:\*$/, ''), policyDocument: policyJson(ctx, p.ResourcePolicyDocument, `${id}.ResourcePolicyDocument`) },
    });
  }
  if (p.BearerTokenAuthenticationEnabled !== undefined) {
    calls.push({
      logicalId: id,
      api: 'PutBearerTokenAuthentication',
      input: { logGroupIdentifier: name, bearerTokenAuthenticationEnabled: bool(p.BearerTokenAuthenticationEnabled, `${id}.BearerTokenAuthenticationEnabled`) },
    });
  }
  return calls;
}

function metricFilterCall(ctx: Ctx, id: string, p: Record<string, any>): LogsCall {
  only(p, METRIC_FILTER_FIELDS, id);
  const input: Record<string, any> = {
    logGroupName: p.LogGroupName === undefined ? undefined : str(ctx, p.LogGroupName, `${id}.LogGroupName`),
    filterName: p.FilterName === undefined ? `cdkpf-${id}` : str(ctx, p.FilterName, `${id}.FilterName`),
    filterPattern: p.FilterPattern === undefined ? undefined : str(ctx, p.FilterPattern, `${id}.FilterPattern`),
  };
  if (p.MetricTransformations !== undefined) {
    const mts = p.MetricTransformations;
    if (!Array.isArray(mts)) throw new MapperError(`${id}.MetricTransformations: not a list`);
    input.metricTransformations = mts.map((m, i) => {
      const w = `${id}.MetricTransformations[${i}]`;
      if (!isObj(m)) throw new MapperError(`${w}: not an object`);
      only(m, TRANSFORMATION_FIELDS, w);
      const out: Record<string, any> = {};
      if (m.MetricName !== undefined) out.metricName = str(ctx, m.MetricName, `${w}.MetricName`);
      if (m.MetricNamespace !== undefined) out.metricNamespace = str(ctx, m.MetricNamespace, `${w}.MetricNamespace`);
      if (m.MetricValue !== undefined) out.metricValue = str(ctx, m.MetricValue, `${w}.MetricValue`);
      if (m.DefaultValue !== undefined) out.defaultValue = num(m.DefaultValue, `${w}.DefaultValue`, false);
      if (m.Dimensions !== undefined) out.dimensions = keyValueMap(ctx, m.Dimensions, `${w}.Dimensions`);
      if (m.Unit !== undefined) out.unit = str(ctx, m.Unit, `${w}.Unit`);
      return out;
    });
  }
  if (p.ApplyOnTransformedLogs !== undefined) input.applyOnTransformedLogs = bool(p.ApplyOnTransformedLogs, `${id}.ApplyOnTransformedLogs`);
  if (p.FieldSelectionCriteria !== undefined) input.fieldSelectionCriteria = str(ctx, p.FieldSelectionCriteria, `${id}.FieldSelectionCriteria`);
  if (p.EmitSystemFieldDimensions !== undefined) input.emitSystemFieldDimensions = strList(ctx, p.EmitSystemFieldDimensions, `${id}.EmitSystemFieldDimensions`);
  for (const k of Object.keys(input)) if (input[k] === undefined) delete input[k];
  return { logicalId: id, api: 'PutMetricFilter', input };
}

function subscriptionFilterCall(ctx: Ctx, id: string, p: Record<string, any>): LogsCall {
  only(p, SUBSCRIPTION_FILTER_FIELDS, id);
  const input: Record<string, any> = {
    logGroupName: p.LogGroupName === undefined ? undefined : str(ctx, p.LogGroupName, `${id}.LogGroupName`),
    filterName: p.FilterName === undefined ? `cdkpf-${id}` : str(ctx, p.FilterName, `${id}.FilterName`),
    filterPattern: p.FilterPattern === undefined ? undefined : str(ctx, p.FilterPattern, `${id}.FilterPattern`),
    destinationArn: p.DestinationArn === undefined ? undefined : str(ctx, p.DestinationArn, `${id}.DestinationArn`),
  };
  if (p.RoleArn !== undefined) input.roleArn = str(ctx, p.RoleArn, `${id}.RoleArn`);
  if (p.Distribution !== undefined) input.distribution = str(ctx, p.Distribution, `${id}.Distribution`);
  if (p.ApplyOnTransformedLogs !== undefined) input.applyOnTransformedLogs = bool(p.ApplyOnTransformedLogs, `${id}.ApplyOnTransformedLogs`);
  if (p.FieldSelectionCriteria !== undefined) input.fieldSelectionCriteria = str(ctx, p.FieldSelectionCriteria, `${id}.FieldSelectionCriteria`);
  if (p.EmitSystemFields !== undefined) input.emitSystemFields = strList(ctx, p.EmitSystemFields, `${id}.EmitSystemFields`);
  for (const k of Object.keys(input)) if (input[k] === undefined) delete input[k];
  return { logicalId: id, api: 'PutSubscriptionFilter', input };
}

/** テンプレート -> API 呼び出しの列（作る順。テンプレートの外のロググループを名前で指していれば、先に空のロググループを作る）。 */
export function toCalls(template: any): LogsCall[] {
  const resources = template?.Resources;
  if (!isObj(resources)) throw new MapperError('template has no Resources');
  const ctx: Ctx = { groups: {}, roles: new Set(), functions: {}, streams: {} };
  const groups: string[] = [];
  const filters: string[] = [];
  for (const [id, res] of Object.entries<any>(resources)) {
    const type = String(res?.Type ?? '');
    if (res?.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const props = res?.Properties ?? {};
    if (!isObj(props)) throw new MapperError(`${id}.Properties: not an object`);
    const literal = (k: string): string | undefined => {
      if (props[k] === undefined) return undefined;
      if (typeof props[k] !== 'string') throw new MapperError(`${id}.${k}: not a string literal`);
      return props[k];
    };
    if (type === LOG_GROUP) { ctx.groups[id] = literal('LogGroupName') ?? `cdkpf-${id}`; groups.push(id); continue; }
    if (type === METRIC_FILTER || type === SUBSCRIPTION_FILTER) { filters.push(id); continue; }
    if (!(type in SUPPORT_FIELDS)) throw new MapperError(`${id}: unsupported resource type ${type}`);
    only(props, SUPPORT_FIELDS[type], id);
    if (type === ROLE) ctx.roles.add(id);
    if (type === FUNCTION) ctx.functions[id] = literal('FunctionName') ?? `cdkpf-${id}`;
    if (type === STREAM) ctx.streams[id] = literal('Name') ?? `cdkpf-${id}`;
  }
  if (!groups.length && !filters.length) throw new MapperError('no CloudWatch Logs resource in the template');
  const calls: LogsCall[] = [];
  for (const id of groups) calls.push(...logGroupCalls(ctx, id, resources[id].Properties ?? {}));
  for (const id of filters) {
    const p = resources[id].Properties ?? {};
    calls.push(resources[id].Type === METRIC_FILTER ? metricFilterCall(ctx, id, p) : subscriptionFilterCall(ctx, id, p));
  }
  // テンプレートの外のロググループ（アカウントにすでにある想定）を先に作る
  const own = new Set(Object.values(ctx.groups));
  const external = [...new Set(calls.filter((c) => c.api === 'PutMetricFilter' || c.api === 'PutSubscriptionFilter')
    .map((c) => c.input.logGroupName).filter((n): n is string => typeof n === 'string' && n !== '' && !own.has(n)))].sort();
  const pre: LogsCall[] = external.map((n) => ({ logicalId: `(existing ${n})`, api: 'CreateLogGroup', input: { logGroupName: n } }));
  return [...pre, ...calls];
}

// ---------------------------------------------------------------- destinations (localization)

export interface Destination { readonly kind: 'lambda' | 'kinesis' | 'firehose'; readonly name: string }

/** 送り先 ARN をエミュレータのアカウントの同名の資源に。作る必要がある資源も返す。対象外の形はそのまま。 */
export function localizeDestination(arn: string): { arn: string; dest?: Destination } {
  const R = EMULATOR_REGION;
  let m = new RegExp(`^arn:aws:lambda:${R}:\\d{12}:function:([A-Za-z0-9_-]{1,64})$`).exec(arn);
  if (m) return { arn: functionArn(m[1]), dest: { kind: 'lambda', name: m[1] } };
  m = new RegExp(`^arn:aws:kinesis:${R}:\\d{12}:stream/([A-Za-z0-9_.-]{1,128})$`).exec(arn);
  if (m) return { arn: streamArn(m[1]), dest: { kind: 'kinesis', name: m[1] } };
  m = new RegExp(`^arn:aws:firehose:${R}:\\d{12}:deliverystream/([A-Za-z0-9_.-]{1,64})$`).exec(arn);
  if (m) return { arn: `arn:aws:firehose:${R}:${EMULATOR_ACCOUNT}:deliverystream/${m[1]}`, dest: { kind: 'firehose', name: m[1] } };
  return { arn };
}

/** IAM ロールの ARN を共通の配信ロールに。ロールの ARN の形でなければそのまま。 */
export const localizeRole = (arn: string): string => (/^arn:aws:iam::\d{12}:role\/.+$/.test(arn) ? DELIVERY_ROLE_ARN : arn);

/** 呼び出しの列をローカル化した複製（送るのはこちら）と、先に作る送り先。 */
export function localize(calls: readonly LogsCall[]): { calls: LogsCall[]; dests: Destination[] } {
  const dests = new Map<string, Destination>();
  const out = calls.map((c) => {
    if (c.api !== 'PutSubscriptionFilter') return c;
    const input = clone(c.input);
    if (typeof input.destinationArn === 'string') {
      const l = localizeDestination(input.destinationArn);
      input.destinationArn = l.arn;
      if (l.dest) dests.set(`${l.dest.kind}/${l.dest.name}`, l.dest);
    }
    if (typeof input.roleArn === 'string') input.roleArn = localizeRole(input.roleArn);
    return { ...c, input };
  });
  return { calls: out, dests: [...dests.values()] };
}

// ---------------------------------------------------------------- round trip

/** DescribeLogGroups の 1 件と比べる形（CreateLogGroup の入力から tags を除く。kmsKeyId は返る名前が同じ）。 */
export function logGroupView(create: Record<string, any>, retention?: number, bearer?: boolean): Record<string, any> {
  const v: Record<string, any> = { logGroupName: create.logGroupName };
  if (create.kmsKeyId !== undefined) v.kmsKeyId = create.kmsKeyId;
  if (create.logGroupClass !== undefined) v.logGroupClass = create.logGroupClass;
  if (create.deletionProtectionEnabled !== undefined) v.deletionProtectionEnabled = create.deletionProtectionEnabled;
  if (retention !== undefined) v.retentionInDays = retention;
  if (bearer !== undefined) v.bearerTokenAuthenticationEnabled = bearer;
  return v;
}

// ---------------------------------------------------------------- template helpers

const idsOf = (template: any, types: readonly string[]): string[] =>
  Object.entries<any>(template?.Resources ?? {}).filter(([, r]) => types.includes(r?.Type)).map(([id]) => id);

function withProps(template: any, id: string, f: (p: Record<string, any>) => void): any {
  const t = clone(template);
  t.Resources[id].Properties ??= {};
  f(t.Resources[id].Properties);
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Gen = Iterable<readonly [string, (p: P) => void]>;

const A = '123456789012';
const R = EMULATOR_REGION;
const DPI = (n: string) => `arn:aws:dataprotection::aws:data-identifier/${n}`;

export const FILTER_PATTERNS: string[] = [
  '', ' ', 'ERROR', 'ERROR WARN', '"Error Code"', '?ERROR ?WARN', '-INFO', 'ERROR -INFO', '?ERROR -INFO', '%ERROR%', '%[0-9]{3}%', '%%', '%unclosed',
  '{ $.level = "ERROR" }', '{ $.level = ERROR }', '{ $.status = 404 }', '{ $.status != 200 }', '{ $.latency > 100 }', '{ $.latency >= 1.5 }',
  '{ $.a = "x" && $.b = "y" }', '{ $.a = "x" || $.b = "y" }', '{ ($.a = 1) && ($.b = 2) }', '{ $.a IS NULL }', '{ $.a NOT EXISTS }',
  '{ $.a IS TRUE }', '{ $.a IS FALSE }', '{ $.arr[0] = "x" }', '{ $.a.b.c = "x" }', '{ $.a = "*x*" }', '{ $.a = %ab+% }', '{ $.a != %ab+% }',
  '{ $.* = "x" }', '{ $.a }', '{ $.a = }', '{ = "x" }', '{ $.a = "x"', '$.a = "x" }', '{}', '{ }', '{ $.a = "x" } extra', '{ a = "x" }',
  '{ $.a == "x" }', '{ $.a = "x" && }', '{ ($.a = 1 }', '{ $.a > "x" }', '{ $.a = 1 } || { $.b = 2 }',
  '[]', '[ip, user]', '[ip, user, ...]', '[..., status]', '[ip, user, status = 404]', '[ip, user, status != 2*]', '[ip, user, status >= 400, ...]',
  '[ip, user, status = %4[0-9]{2}%]', '[w1 = "x" || w1 = "y"]', '[ip, , status]', '[ip user]', '[ip, user,]', '[unclosed', 'closed]', '[ip, ip]',
  '[status > ]', '[ip, user, status = 404 && size > 0]', '"unclosed', 'a"b', '\\', 'ERROR\n', 'ERROR\tWARN', '{ $.a = "x" }\n',
  'x'.repeat(1024), 'x'.repeat(1025), `{ $.a = "${'x'.repeat(1010)}" }`,
];
const FILTER_NAMES = ['', 'pf', 'pf-filter', 'pf:filter', 'pf*filter', 'pf filter', 'pf/filter', 'pf_filter.v1', 'テスト', '#pf', 'x'.repeat(512), 'x'.repeat(513)];
const METRIC_NAMES = ['pf', '', 'a:b', 'a*b', 'a$b', 'a b', 'a/b', 'テスト', 'x'.repeat(255), 'x'.repeat(256), '$.name', '{x}'];
const NAMESPACES = ['PF', 'PF/Custom', 'AWS/Custom', 'aws/custom', 'AWS', 'AWS/', 'AWSx/y', '', 'a:b', 'a*b', 'a$b', 'a b', '/PF',
  'x'.repeat(255), 'x'.repeat(256), '$.ns'];
const METRIC_VALUES = ['1', '0', '-1', '1.5', '1e3', '$.latency', '$.a.b', '$.arr[0]', '$latency', '$3', 'abc', '', '$.', '$', '${x}', '$.a + 1'];
const DEFAULT_VALUES: unknown[] = [0, 1, -1, 1.5, 1e300, '0'];
const UNITS = ['Count', 'Seconds', 'Bytes/Second', 'None', 'Percent', 'count', 'Bogus', ''];
const DIM_KEYS = ['d', '', 'a:b', 'a b', '@x', 'x'.repeat(255), 'x'.repeat(256), 'テスト'];
const DIM_VALUES = ['$.a', '$.level', 'literal', '$a', '$1', '', '$.a.b', '$.', '$.arr[0]', '${a}', '$.*'];
const EMIT_DIMS: string[][] = [[], ['@aws.account'], ['@aws.region'], ['@aws.account', '@aws.region'], ['@aws.account', '@aws.account'], ['bogus'], ['']];
const FIELD_SELECTION = ['', '@aws.region = "us-east-1"', '@aws.account = "123456789012"', '@aws.region IN ["us-east-1", "us-west-2"]',
  '@aws.region NOT IN ["us-east-1"]', '@logStream = "x"', 'bogus criteria', '@aws.region = ', '@aws.region != "x"',
  '@aws.region = "a" AND @aws.account = "b"', '@aws.region = "a" OR @aws.account = "b"', '@aws.region = us-east-1', `@aws.region = "${'x'.repeat(2000)}"`];
const RETENTIONS: unknown[] = [0, 1, 2, 3, 5, 6, 7, 8, 14, 30, 365, 366, 400, 545, 731, 1827, 3653, 3654, -1, '7'];
const CLASSES = ['STANDARD', 'INFREQUENT_ACCESS', 'DELIVERY', 'Standard', ''];
const LG_NAMES = ['', 'a', '/pf/x', 'x'.repeat(512), 'x'.repeat(513), 'a b', 'a:b', 'a*b', 'a#b', '/aws/lambda/x', 'aws/x', 'テスト', '.', '-_/#.'];
const DESTINATIONS = [
  `arn:aws:lambda:${R}:${A}:function:pf-fn`, `arn:aws:lambda:${R}:${A}:function:pf-fn:live`, `arn:aws:lambda:eu-west-1:${A}:function:pf-fn`,
  `arn:aws:kinesis:${R}:${A}:stream/pf-stream`, `arn:aws:firehose:${R}:${A}:deliverystream/pf-stream`,
  `arn:aws:sns:${R}:${A}:pf-topic`, `arn:aws:sqs:${R}:${A}:pf-queue`, `arn:aws:logs:${R}:${A}:destination:pf-dest`, 'arn:aws:s3:::pf-bucket',
  `arn:aws:logs:${R}:${A}:log-group:pf-other`, 'not-an-arn', '',
];
const ROLE_ARNS = [`arn:aws:iam::${A}:role/pf-logs-role`, `arn:aws:iam::${A}:role/path/pf-logs-role`, `arn:aws:iam::${A}:user/pf`, 'not-an-arn', ''];
const DISTRIBUTIONS = ['ByLogStream', 'Random', 'random', ''];
const EMIT_FIELDS: string[][] = [[], ['@aws.account'], ['@aws.region'], ['@aws.account', '@aws.region'], ['bogus']];

const fields = (n: number, f = (i: number) => `f${i}`) => Array.from({ length: n }, (_, i) => f(i));

const dppStatement = (sid: string, ids: string[], op: Record<string, unknown>) => ({ Sid: sid, DataIdentifier: ids, Operation: op });
const AUDIT = { Audit: { FindingsDestination: {} } };
const DEIDENTIFY = { Deidentify: { MaskConfig: {} } };
const dpp = (stmts: unknown[], extra: Record<string, unknown> = {}) => ({ Name: 'pf-dpp', Version: '2021-06-01', Statement: stmts, ...extra });
const EMAIL = [DPI('EmailAddress')];
const DATA_PROTECTION: unknown[] = [
  dpp([dppStatement('audit', EMAIL, AUDIT), dppStatement('deidentify', EMAIL, DEIDENTIFY)]),
  dpp([dppStatement('audit', EMAIL, AUDIT), dppStatement('deidentify', EMAIL, DEIDENTIFY)], { Version: '' }),
  dpp([dppStatement('audit', EMAIL, AUDIT), dppStatement('deidentify', EMAIL, DEIDENTIFY)], { Description: 'd' }),
  { Version: '2021-06-01', Statement: [dppStatement('audit', EMAIL, AUDIT), dppStatement('deidentify', EMAIL, DEIDENTIFY)] },
  { Name: 'pf-dpp', Statement: [dppStatement('audit', EMAIL, AUDIT), dppStatement('deidentify', EMAIL, DEIDENTIFY)] },
  dpp([]),
  dpp([dppStatement('deidentify', EMAIL, DEIDENTIFY)]),
  dpp([dppStatement('deidentify', EMAIL, DEIDENTIFY), dppStatement('audit', EMAIL, AUDIT)]),
  dpp([dppStatement('audit', EMAIL, AUDIT), dppStatement('audit2', EMAIL, AUDIT)]),
  dpp([dppStatement('audit', EMAIL, AUDIT), dppStatement('deidentify', EMAIL, DEIDENTIFY), dppStatement('extra', EMAIL, AUDIT)]),
  dpp([dppStatement('both', EMAIL, { ...AUDIT, ...DEIDENTIFY }), dppStatement('deidentify', EMAIL, DEIDENTIFY)]),
  dpp([dppStatement('audit', EMAIL, {}), dppStatement('deidentify', EMAIL, DEIDENTIFY)]),
  dpp([{ DataIdentifier: EMAIL, Operation: AUDIT }, { DataIdentifier: EMAIL, Operation: DEIDENTIFY }]),
  dpp([dppStatement('audit', [], AUDIT), dppStatement('deidentify', [], DEIDENTIFY)]),
  dpp([dppStatement('audit', [DPI('Bogus')], AUDIT), dppStatement('deidentify', [DPI('Bogus')], DEIDENTIFY)]),
  dpp([dppStatement('audit', ['arn:aws:dataprotection:us-east-1::data-identifier/EmailAddress'], AUDIT),
    dppStatement('deidentify', ['arn:aws:dataprotection:us-east-1::data-identifier/EmailAddress'], DEIDENTIFY)]),
  dpp([dppStatement('audit', [DPI('EmailAddress'), DPI('EmailAddress')], AUDIT), dppStatement('deidentify', EMAIL, DEIDENTIFY)]),
  dpp([dppStatement('audit', [DPI('Address'), DPI('AwsSecretKey'), DPI('CreditCardNumber')], AUDIT),
    dppStatement('deidentify', [DPI('CreditCardNumber'), DPI('Address'), DPI('AwsSecretKey')], DEIDENTIFY)]),
  dpp([dppStatement('audit', ['EmployeeId'], AUDIT), dppStatement('deidentify', ['EmployeeId'], DEIDENTIFY)],
    { Configuration: { CustomDataIdentifier: [{ Name: 'EmployeeId', Regex: 'EID-\\d{9}' }] } }),
  dpp([dppStatement('audit', ['EmployeeId'], AUDIT), dppStatement('deidentify', ['EmployeeId'], DEIDENTIFY)]),
  dpp([dppStatement('audit', ['EmployeeId', DPI('EmailAddress')], AUDIT), dppStatement('deidentify', ['EmployeeId', DPI('EmailAddress')], DEIDENTIFY)],
    { Configuration: { CustomDataIdentifier: [{ Name: 'EmployeeId', Regex: 'EID-\\d{9}' }] } }),
  dpp([dppStatement('audit', EMAIL, { Audit: { FindingsDestination: { CloudWatchLogs: { LogGroup: 'pf-findings' } } } }), dppStatement('deidentify', EMAIL, DEIDENTIFY)]),
  dpp([dppStatement('audit', EMAIL, { Audit: { FindingsDestination: { S3: { Bucket: 'pf-bucket' } } } }), dppStatement('deidentify', EMAIL, DEIDENTIFY)]),
  dpp([dppStatement('audit', EMAIL, { Audit: { FindingsDestination: { Firehose: { DeliveryStream: 'pf-stream' } } } }), dppStatement('deidentify', EMAIL, DEIDENTIFY)]),
  dpp([dppStatement('audit', EMAIL, { Audit: {} }), dppStatement('deidentify', EMAIL, DEIDENTIFY)]),
  dpp([dppStatement('audit', EMAIL, AUDIT), dppStatement('deidentify', EMAIL, { Deidentify: {} })]),
  dpp([dppStatement('audit', EMAIL, AUDIT), dppStatement('deidentify', EMAIL, { Deidentify: { MaskConfig: { Foo: 1 } } })]),
];
const FIELD_INDEX: unknown[] = [
  { Fields: [] }, { Fields: ['a'] }, { Fields: fields(20) }, { Fields: fields(21) }, { Fields: ['@logStream'] }, { Fields: ['@ingestionTime'] },
  { Fields: ['$.a'] }, { Fields: ['a.b'] }, { Fields: ['a', 'a'] }, { Fields: [''] }, { Fields: ['x'.repeat(100)] }, { Fields: ['x'.repeat(101)] },
  { Fields: ['a b'] }, {}, { Fields: ['a'], Extra: 1 }, { Fields: 'a' }, { Fields: fields(20, (i) => `field_${i}_${'x'.repeat(80)}`) },
];

function* logGroupGens(base: P): Gen {
  for (const k of Object.keys(base)) yield ['omission', (p) => { delete p[k]; }];
  for (const v of RETENTIONS) yield ['retention', (p) => { p.RetentionInDays = v; }];
  for (const v of CLASSES) yield ['log-group-class', (p) => { p.LogGroupClass = v; }];
  for (const v of LG_NAMES) yield ['log-group-name', (p) => { p.LogGroupName = v; }];
  for (const v of [true, false]) yield ['deletion-protection', (p) => { p.DeletionProtectionEnabled = v; }];
  for (const v of [true, false]) yield ['bearer-token', (p) => { p.BearerTokenAuthenticationEnabled = v; }];
  for (const n of [1, 50, 51]) yield ['tags', (p) => { p.Tags = Array.from({ length: n }, (_, i) => ({ Key: `k${i}`, Value: 'v' })); }];
  for (const t of [{ Key: 'aws:x', Value: 'v' }, { Key: '', Value: 'v' }, { Key: 'k', Value: '' }, { Key: 'x'.repeat(128), Value: 'x'.repeat(256) },
    { Key: 'x'.repeat(129), Value: 'v' }, { Key: 'k', Value: 'x'.repeat(257) }, { Key: 'a:b', Value: '#' }]) yield ['tags', (p) => { p.Tags = [t]; }];
  for (const v of DATA_PROTECTION) yield ['data-protection', (p) => { p.DataProtectionPolicy = clone(v); }];
  for (const v of FIELD_INDEX) yield ['field-index', (p) => { p.FieldIndexPolicies = [clone(v)]; }];
  yield ['field-index', (p) => { p.FieldIndexPolicies = []; }];
  for (const cls of ['INFREQUENT_ACCESS', 'DELIVERY']) {
    yield ['class-combo', (p) => { p.LogGroupClass = cls; p.FieldIndexPolicies = [{ Fields: ['a'] }]; }];
    yield ['class-combo', (p) => { p.LogGroupClass = cls; p.DataProtectionPolicy = clone(DATA_PROTECTION[0]); }];
    yield ['class-combo', (p) => { p.LogGroupClass = cls; p.RetentionInDays = 7; }];
    yield ['class-combo', (p) => { p.LogGroupClass = cls; p.RetentionInDays = 3653; }];
    yield ['class-combo', (p) => { p.LogGroupClass = cls; p.BearerTokenAuthenticationEnabled = true; }];
  }
  yield ['resource-policy', (p) => {
    p.ResourcePolicyDocument = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'delivery.logs.amazonaws.com' }, Action: 'logs:PutLogEvents', Resource: '*' }] };
  }];
  yield ['resource-policy', (p) => { p.ResourcePolicyDocument = { Statement: [] }; }];
  yield ['resource-policy', (p) => { p.ResourcePolicyDocument = { Version: '2012-10-17', Statement: [{ Effect: 'Maybe', Action: 'logs:*', Resource: '*' }] }; }];
}

function* patternGens(): Gen {
  for (const v of FILTER_PATTERNS) yield ['filter-pattern', (p) => { p.FilterPattern = v; }];
}

function* commonFilterGens(base: P): Gen {
  for (const k of Object.keys(base)) if (k !== 'LogGroupName') yield ['omission', (p) => { delete p[k]; }];
  yield* patternGens();
  for (const v of FILTER_NAMES) yield ['filter-name', (p) => { p.FilterName = v; }];
  for (const v of FIELD_SELECTION) yield ['field-selection', (p) => { p.FieldSelectionCriteria = v; }];
  for (const v of [true, false]) yield ['apply-on-transformed', (p) => { p.ApplyOnTransformedLogs = v; }];
  yield ['log-group-ref', (p) => { p.LogGroupName = 'pf-external-group'; }];
  yield ['log-group-ref', (p) => { p.LogGroupName = ''; }];
}

function* metricFilterGens(base: P): Gen {
  yield* commonFilterGens(base);
  for (const v of EMIT_DIMS) yield ['emit-system-dimensions', (p) => { p.EmitSystemFieldDimensions = clone(v); }];
  const mts: any[] = Array.isArray(base.MetricTransformations) ? base.MetricTransformations : [];
  yield ['transformation-count', (p) => { p.MetricTransformations = []; }];
  if (mts.length) yield ['transformation-count', (p) => { p.MetricTransformations.push({ ...clone(mts[0]), MetricName: 'pf2' }); }];
  for (const [i, m] of mts.entries()) {
    if (!isObj(m)) continue;
    for (const k of Object.keys(m)) yield ['omission', (p) => { delete p.MetricTransformations[i][k]; }];
    for (const v of METRIC_NAMES) yield ['metric-name', (p) => { p.MetricTransformations[i].MetricName = v; }];
    for (const v of NAMESPACES) yield ['metric-namespace', (p) => { p.MetricTransformations[i].MetricNamespace = v; }];
    for (const v of METRIC_VALUES) yield ['metric-value', (p) => { p.MetricTransformations[i].MetricValue = v; }];
    for (const v of DEFAULT_VALUES) yield ['default-value', (p) => { p.MetricTransformations[i].DefaultValue = v; }];
    for (const v of UNITS) yield ['unit', (p) => { p.MetricTransformations[i].Unit = v; }];
    for (const n of [0, 1, 3, 4]) {
      yield ['dimension-count', (p) => { p.MetricTransformations[i].Dimensions = Array.from({ length: n }, (_, j) => ({ Key: `d${j}`, Value: `$.f${j}` })); }];
    }
    for (const v of DIM_KEYS) yield ['dimension-key', (p) => { p.MetricTransformations[i].Dimensions = [{ Key: v, Value: '$.a' }]; }];
    for (const v of DIM_VALUES) yield ['dimension-value', (p) => { p.MetricTransformations[i].Dimensions = [{ Key: 'd', Value: v }]; }];
    yield ['dimension-default', (p) => { p.MetricTransformations[i].Dimensions = [{ Key: 'd', Value: '$.a' }]; p.MetricTransformations[i].DefaultValue = 0; }];
    yield ['dimension-default', (p) => { delete p.MetricTransformations[i].Dimensions; p.MetricTransformations[i].DefaultValue = 0; }];
    // 空白区切りの形と、その中で参照する $field
    yield ['pattern-value', (p) => { p.FilterPattern = '[ip, user, status, size]'; p.MetricTransformations[i].MetricValue = '$size'; }];
    yield ['pattern-value', (p) => { p.FilterPattern = '[ip, user, status, size]'; p.MetricTransformations[i].MetricValue = '$.size'; }];
    yield ['pattern-value', (p) => { p.FilterPattern = '[ip, user, status, size]'; p.MetricTransformations[i].MetricValue = '$nope'; }];
    yield ['pattern-value', (p) => { p.FilterPattern = '[ip, user, status, size]'; p.MetricTransformations[i].Dimensions = [{ Key: 'status', Value: '$status' }]; }];
    yield ['pattern-value', (p) => { p.FilterPattern = 'ERROR'; p.MetricTransformations[i].MetricValue = '$.latency'; }];
    yield ['pattern-value', (p) => { p.FilterPattern = 'ERROR'; p.MetricTransformations[i].Dimensions = [{ Key: 'd', Value: '$.a' }]; }];
    yield ['pattern-value', (p) => { p.FilterPattern = '{ $.a = "x" }'; p.MetricTransformations[i].MetricValue = '$a'; }];
  }
}

function* subscriptionFilterGens(base: P): Gen {
  yield* commonFilterGens(base);
  for (const v of DISTRIBUTIONS) yield ['distribution', (p) => { p.Distribution = v; }];
  for (const v of EMIT_FIELDS) yield ['emit-system-fields', (p) => { p.EmitSystemFields = clone(v); }];
  for (const d of DESTINATIONS) {
    yield ['destination', (p) => { p.DestinationArn = d; }];
    yield ['destination-role', (p) => { p.DestinationArn = d; p.RoleArn = ROLE_ARNS[0]; }];
    yield ['destination-role', (p) => { p.DestinationArn = d; delete p.RoleArn; }];
  }
  for (const r of ROLE_ARNS) yield ['role', (p) => { p.RoleArn = r; }];
}

/** 同じロググループに 2 つ目・3 つ目のフィルターを足す（サブスクリプションは 1 グループ 2 つまで）。 */
function* siblingFilters(pass: any, id: string): Iterable<Mutant> {
  const res = pass.Resources[id];
  for (const n of [1, 2]) {
    const t = clone(pass);
    for (let i = 0; i < n; i++) {
      const c = clone(res);
      c.Properties = { ...c.Properties, FilterName: `pf-sibling-${i}` };
      t.Resources[`${id}Sibling${i}`] = c;
    }
    yield ['sibling-filters', t];
  }
}

function* allMutants(pass: any): Iterable<Mutant> {
  for (const id of idsOf(pass, [LOG_GROUP])) {
    for (const [kind, f] of logGroupGens(pass.Resources[id].Properties ?? {})) yield [kind, withProps(pass, id, f)];
  }
  for (const id of idsOf(pass, [METRIC_FILTER])) {
    for (const [kind, f] of metricFilterGens(pass.Resources[id].Properties ?? {})) yield [kind, withProps(pass, id, f)];
    yield* siblingFilters(pass, id);
  }
  for (const id of idsOf(pass, [SUBSCRIPTION_FILTER])) {
    for (const [kind, f] of subscriptionFilterGens(pass.Resources[id].Properties ?? {})) yield [kind, withProps(pass, id, f)];
    yield* siblingFilters(pass, id);
  }
  // フィルターのロググループのクラスを変える（Standard 以外ではフィルターが作れない）
  for (const lg of idsOf(pass, [LOG_GROUP])) {
    if (!idsOf(pass, [METRIC_FILTER, SUBSCRIPTION_FILTER]).length) continue;
    for (const cls of CLASSES) yield ['filter-group-class', withProps(pass, lg, (p) => { p.LogGroupClass = cls; })];
  }
}

// ---------------------------------------------------------------- emulator call

interface Clients { logs: CloudWatchLogsClient; iam: IAMClient; lambda: LambdaClient; kinesis: KinesisClient; firehose: FirehoseClient; s3: S3Client }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    const host = new URL(conn.endpoint).hostname;
    c = {
      logs: new CloudWatchLogsClient(cfg),
      iam: new IAMClient(cfg),
      lambda: new LambdaClient(cfg),
      kinesis: new KinesisClient({ ...cfg, requestHandler: new NodeHttpHandler(cfg.requestHandler) }),
      firehose: new FirehoseClient(cfg),
      s3: new S3Client({ ...cfg, forcePathStyle: true }),
    };
    for (const x of Object.values(c)) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const already = (e: any) => /AlreadyExists|ResourceInUse|ResourceConflict|EntityAlreadyExists/.test(String(e?.name ?? e?.Code ?? ''));

/** 接続ごとに 1 回だけ作る資源（名前 -> 作成の Promise）。 */
const provisioned = new WeakMap<EmulatorConnection, Map<string, Promise<void>>>();
function once(conn: EmulatorConnection, key: string, f: () => Promise<void>): Promise<void> {
  let m = provisioned.get(conn);
  if (!m) { m = new Map(); provisioned.set(conn, m); }
  let p = m.get(key);
  if (!p) {
    p = f().catch((e) => { m!.delete(key); throw e; });
    m.set(key, p);
  }
  return p;
}

function deliveryRole(conn: EmulatorConnection): Promise<void> {
  return once(conn, 'role', async () => {
    const c = clients(conn);
    await c.iam.send(new CreateRoleCommand({
      RoleName: DELIVERY_ROLE,
      AssumeRolePolicyDocument: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: ['logs.amazonaws.com', 'firehose.amazonaws.com', 'lambda.amazonaws.com'] }, Action: 'sts:AssumeRole' }] }),
    })).catch((e) => { if (!already(e)) throw e; });
    await c.iam.send(new PutRolePolicyCommand({
      RoleName: DELIVERY_ROLE,
      PolicyName: 'delivery',
      PolicyDocument: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: ['kinesis:*', 'firehose:*', 's3:*', 'logs:*'], Resource: '*' }] }),
    }));
  });
}

function provision(conn: EmulatorConnection, d: Destination): Promise<void> {
  return once(conn, `${d.kind}/${d.name}`, async () => {
    const c = clients(conn);
    await deliveryRole(conn);
    if (d.kind === 'lambda') {
      await c.lambda.send(new CreateFunctionCommand({
        FunctionName: d.name,
        Runtime: 'python3.12',
        Handler: 'index.handler',
        Role: DELIVERY_ROLE_ARN,
        Code: { ZipFile: zipOne('index.py', 'def handler(e, c):\n  return 0\n') },
      })).catch((e) => { if (!already(e)) throw e; });
      await c.lambda.send(new AddPermissionCommand({
        FunctionName: d.name, StatementId: 'cdkpf-logs', Action: 'lambda:InvokeFunction', Principal: 'logs.amazonaws.com',
      })).catch((e) => { if (!already(e)) throw e; });
    } else if (d.kind === 'kinesis') {
      await c.kinesis.send(new CreateStreamCommand({ StreamName: d.name, ShardCount: 1 })).catch((e) => { if (!already(e)) throw e; });
      for (let i = 0; i < 30; i++) {
        const s = await c.kinesis.send(new DescribeStreamSummaryCommand({ StreamName: d.name }));
        if (s.StreamDescriptionSummary?.StreamStatus === 'ACTIVE') return;
        await sleep(500);
      }
      throw new Error(`kinesis stream ${d.name} did not become ACTIVE`);
    } else {
      await once(conn, 'bucket', async () => {
        await c.s3.send(new CreateBucketCommand({ Bucket: 'cdkpf-logs-firehose' })).catch((e) => { if (!/BucketAlready/.test(String(e?.name))) throw e; });
      });
      await c.firehose.send(new CreateDeliveryStreamCommand({
        DeliveryStreamName: d.name,
        DeliveryStreamType: 'DirectPut',
        S3DestinationConfiguration: { RoleARN: DELIVERY_ROLE_ARN, BucketARN: 'arn:aws:s3:::cdkpf-logs-firehose' },
      })).catch((e) => { if (!already(e)) throw e; });
      for (let i = 0; i < 60; i++) {
        const s = await c.firehose.send(new DescribeDeliveryStreamCommand({ DeliveryStreamName: d.name }));
        if (s.DeliveryStreamDescription?.DeliveryStreamStatus === 'ACTIVE') return;
        await sleep(500);
      }
      throw new Error(`firehose stream ${d.name} did not become ACTIVE`);
    }
  });
}

async function send(c: Clients, x: LogsCall): Promise<void> {
  const i = x.input as any;
  switch (x.api) {
    case 'CreateLogGroup': await c.logs.send(new CreateLogGroupCommand(i)); return;
    case 'PutRetentionPolicy': await c.logs.send(new PutRetentionPolicyCommand(i)); return;
    case 'PutDataProtectionPolicy': await c.logs.send(new PutDataProtectionPolicyCommand(i)); return;
    case 'PutIndexPolicy': await c.logs.send(new PutIndexPolicyCommand(i)); return;
    case 'PutResourcePolicy': await c.logs.send(new PutResourcePolicyCommand(i)); return;
    case 'PutBearerTokenAuthentication': await c.logs.send(new PutBearerTokenAuthenticationCommand(i)); return;
    case 'PutMetricFilter': await c.logs.send(new PutMetricFilterCommand(i)); return;
    case 'PutSubscriptionFilter': await c.logs.send(new PutSubscriptionFilterCommand(i)); return;
  }
}

const parse = (s: unknown): unknown => { try { return JSON.parse(String(s)); } catch { return s; } };

async function roundTrip(c: Clients, calls: readonly LogsCall[]): Promise<string[]> {
  const out: string[] = [];
  const at = (id: string, ms: string[]) => out.push(...ms.map((m) => `${id}.${m}`));
  const creates = calls.filter((x) => x.api === 'CreateLogGroup');
  for (const cr of creates) {
    const name = cr.input.logGroupName;
    const mine = calls.filter((x) => x.logicalId === cr.logicalId);
    const retention = mine.find((x) => x.api === 'PutRetentionPolicy')?.input.retentionInDays;
    const bearer = mine.find((x) => x.api === 'PutBearerTokenAuthentication')?.input.bearerTokenAuthenticationEnabled;
    const got = await c.logs.send(new DescribeLogGroupsCommand({ logGroupNamePrefix: name }));
    const found = (got.logGroups ?? []).filter((g) => g.logGroupName === name);
    if (found.length !== 1) { out.push(`${cr.logicalId}: DescribeLogGroups returned ${found.length} groups`); continue; }
    at(cr.logicalId, subsetMismatches(canonicalJson(logGroupView(cr.input, retention, bearer)), canonicalJson(found[0])));
    if (cr.input.tags !== undefined) {
      const tags = await c.logs.send(new ListTagsForResourceCommand({ resourceArn: logGroupArn(name).replace(/:\*$/, '') }));
      at(cr.logicalId, subsetMismatches(canonicalJson(cr.input.tags), canonicalJson(tags.tags ?? {})).map((m) => `tags${m}`));
    }
    const dp = mine.find((x) => x.api === 'PutDataProtectionPolicy');
    if (dp) {
      const g = await c.logs.send(new GetDataProtectionPolicyCommand({ logGroupIdentifier: name }));
      at(cr.logicalId, subsetMismatches(parse(dp.input.policyDocument), parse(g.policyDocument)).map((m) => `dataProtection${m}`));
    }
    const ip = mine.find((x) => x.api === 'PutIndexPolicy');
    if (ip) {
      const g = await c.logs.send(new DescribeIndexPoliciesCommand({ logGroupIdentifiers: [name] }));
      const docs = (g.indexPolicies ?? []).map((x) => parse(x.policyDocument));
      if (docs.length !== 1) out.push(`${cr.logicalId}: DescribeIndexPolicies returned ${docs.length} policies`);
      else at(cr.logicalId, subsetMismatches(parse(ip.input.policyDocument), docs[0]).map((m) => `indexPolicy${m}`));
    }
  }
  for (const f of calls) {
    if (f.api !== 'PutMetricFilter' && f.api !== 'PutSubscriptionFilter') continue;
    const { logGroupName, ...rest } = f.input;
    const list: any[] = f.api === 'PutMetricFilter'
      ? (await c.logs.send(new DescribeMetricFiltersCommand({ logGroupName, filterNamePrefix: rest.filterName }))).metricFilters ?? []
      : (await c.logs.send(new DescribeSubscriptionFiltersCommand({ logGroupName, filterNamePrefix: rest.filterName }))).subscriptionFilters ?? [];
    const found = list.filter((x) => x.filterName === rest.filterName);
    if (found.length !== 1) { out.push(`${f.logicalId}: Describe returned ${found.length} filters`); continue; }
    at(f.logicalId, subsetMismatches(canonicalJson(rest), canonicalJson(found[0])));
  }
  return out;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let mapped: LogsCall[];
  try {
    mapped = toCalls(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { calls, dests } = localize(mapped);
  const c = clients(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  try {
    await deliveryRole(conn);
    for (const d of dests) await provision(conn, d);
  } catch (e) {
    return fail('prerequisite', e);
  }
  const created: string[] = [];
  try {
    for (const x of calls) {
      try {
        await send(c, x);
        if (x.api === 'CreateLogGroup') created.push(x.input.logGroupName);
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail('put', e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        if (x.logicalId.startsWith('(existing')) return fail('create_placeholder', e);
        // 前の呼び出しのロググループが残っていた（同じ固定名）。片付けの失敗なので判定しない
        if (x.api === 'CreateLogGroup' && se.code === 'ResourceAlreadyExistsException') return fail('leftover', e);
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${x.logicalId} ${x.api}: ${se.message}` };
      }
    }
    try {
      return { outcome: 'accepted', roundTripMismatches: await roundTrip(c, calls) };
    } catch (e) {
      return fail('get', e);
    }
  } finally {
    for (const n of created.reverse()) {
      await c.logs.send(new PutLogGroupDeletionProtectionCommand({ logGroupIdentifier: n, deletionProtectionEnabled: false })).catch(() => undefined);
      await c.logs.send(new DeleteLogGroupCommand({ logGroupName: n })).catch(() => undefined);
    }
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const RULES_DIR = path.join(__dirname, '..', '..', 'rules', 'logs');
const targets = new Map<string, boolean>();
/** rules/logs/ のルールのうち、meta.yaml#resourceTypes がすべてロググループ・メトリクスフィルター・サブスクリプションフィルターのもの（異常検知・変換は別の API）。 */
export function isTargetRule(id: string): boolean {
  let hit = targets.get(id);
  if (hit === undefined) {
    const file = path.join(RULES_DIR, id, 'meta.yaml');
    const types: unknown = fs.existsSync(file) ? YAML.parse(fs.readFileSync(file, 'utf8'))?.resourceTypes : undefined;
    hit = Array.isArray(types) && types.length > 0 && types.every((t) => LOGS_TYPES.includes(t));
    targets.set(id, hit);
  }
  return hit;
}

export const logs: ApiFamily = {
  name: 'logs',
  resourceTypes: [...LOGS_TYPES, ROLE, FUNCTION, PERMISSION, STREAM],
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
    for (const id of idsOf(template, LOGS_TYPES)) {
      const props = template.Resources[id].Properties ?? {};
      for (const k of Object.keys(props)) {
        yield [`remove ${id}.${k}`, withProps(template, id, (p) => { delete p[k]; })];
        const v = props[k];
        if (Array.isArray(v) && v.length > 1) {
          for (let i = 0; i < v.length; i++) yield [`remove ${id}.${k}[${i}]`, withProps(template, id, (p) => { p[k].splice(i, 1); })];
        }
      }
      for (const [i, m] of (Array.isArray(props.MetricTransformations) ? props.MetricTransformations : []).entries()) {
        for (const k of Object.keys(isObj(m) ? m : {})) {
          yield [`remove ${id}.MetricTransformations[${i}].${k}`, withProps(template, id, (p) => { delete p.MetricTransformations[i][k]; })];
        }
      }
    }
  },
  focus: (template) => Object.fromEntries(idsOf(template, LOGS_TYPES).map((id) => [id, template.Resources[id].Properties])),
};

// テスト用
export const _internal = { allMutants, FIELD_INDEX, DATA_PROTECTION };
