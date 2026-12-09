/**
 * emulator-sweep の EventBridge ルール ファミリー（AWS::Events::Rule -> PutRule + PutTargets、往復は DescribeRule /
 * ListTargetsByRule / ListTagsForResource）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの AWS::Events::Rule をテンプレート順にすべて PutRule し、
 * Targets があれば続けて PutTargets する（CloudFormation のハンドラと同じ 2 段）。どれか 1 つでも拒否されれば
 * テンプレートとして拒否。PutTargets は例外ではなく FailedEntries で失敗を返すので、それも拒否として扱う。
 *
 * ルールが参照する前提リソースは、先にエミュレータの中へ作る（テンプレートにあるものは参照の有無によらず全部）:
 *   - AWS::SQS::Queue -> CreateQueue（FifoQueue など一部の属性）
 *   - AWS::SNS::Topic -> CreateTopic
 *   - AWS::IAM::Role -> CreateRole（AssumeRolePolicyDocument）
 *   - AWS::Events::EventBus -> CreateEventBus（スケジュールや EventBusName のルールに要る）
 * それ以外のリソースタイプ（ECS、Lambda、プローブのカスタムリソースなど）は MapperError。名前が無ければ `cdkpf-<LogicalId>`
 * （FIFO は `.fifo` 付き）を付ける。名前は決定的にして、変異体の重複排除を効かせる（呼び出しの最後に全部消す）。
 *
 * 組み込み関数は Ref / Fn::GetAtt / Fn::Sub / Fn::Join を、上の前提リソースと疑似パラメータ（AWS::AccountId は
 * エミュレータのアカウント）についてだけ解く。それ以外は MapperError。EventPattern はオブジェクトなら中の参照を解いて
 * JSON 文字列に、文字列ならそのまま送る。空オブジェクトの EventPattern は CloudFormation が送らない（API に "{}" を
 * 送ると "Empty objects are not allowed" だが、CloudFormation 経由では "Parameter(s) EventPattern or ScheduleExpression
 * must be specified" になる: pf-events-pattern-empty の evidence と 2026-12-09 us-east-1 の PutRule 実測）ので落とす。
 *
 * Targets の項目名は CloudFormation と API でほぼ同じ。違うのは EcsParameters の
 * NetworkConfiguration.AwsVpcConfiguration（API は awsvpcConfiguration）、PlacementStrategies（PlacementStrategy）、
 * TagList（Tags）だけ。整数・真偽値は CloudFormation と同じく文字列リテラルも受けて型をそろえる。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-eventbridge / iam / sns / sqs は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateEventBusCommand,
  DeleteEventBusCommand,
  DeleteRuleCommand,
  DescribeRuleCommand,
  EventBridgeClient,
  ListTagsForResourceCommand,
  ListTargetsByRuleCommand,
  PutRuleCommand,
  PutTargetsCommand,
  RemoveTargetsCommand,
} from '@aws-sdk/client-eventbridge';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, DeleteRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTopicCommand, DeleteTopicCommand, SNSClient } from '@aws-sdk/client-sns';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateQueueCommand, DeleteQueueCommand, SQSClient } from '@aws-sdk/client-sqs';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

export const RULE = 'AWS::Events::Rule';
export const QUEUE = 'AWS::SQS::Queue';
export const TOPIC = 'AWS::SNS::Topic';
export const ROLE = 'AWS::IAM::Role';
export const BUS = 'AWS::Events::EventBus';
/** エミュレータのアカウント（ARN に現れる値。1.0.1111 で実測）。 */
export const EMULATOR_ACCOUNT = '000000000000';
export const REGION = 'us-east-1';
/** Fn::Sub の ${AWS::StackName} に使う固定のスタック名。 */
export const STACK_NAME = 'cdkpf-emu';

// ---------------------------------------------------------------- mapper

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

export interface Prereq {
  readonly kind: 'queue' | 'topic' | 'role' | 'bus';
  readonly name: string;
  readonly attributes?: Record<string, string>;
  readonly assumeRolePolicyDocument?: string;
  readonly description?: string;
}

export interface RuleCall {
  readonly logicalId: string;
  readonly rule: Record<string, unknown>;
  readonly targets?: Record<string, unknown>[];
}

export interface EventsApiInput {
  readonly Prerequisites?: Record<string, Prereq>;
  readonly Rules: RuleCall[];
}

/** API の項目の型。obj は CloudFormation 名 -> [API 名, 型]。 */
type Spec = 'str' | 'int' | 'bool' | 'strList' | 'strMap' | { obj: Record<string, readonly [string, Spec]> } | { list: Spec };
const same = (fields: Record<string, Spec>): { obj: Record<string, readonly [string, Spec]> } =>
  ({ obj: Object.fromEntries(Object.entries(fields).map(([k, s]) => [k, [k, s] as const])) });

const KEY_VALUE = same({ Key: 'str', Value: 'str' });
const ECS_PARAMETERS: Spec = {
  obj: {
    ...same({
      TaskDefinitionArn: 'str', TaskCount: 'int', LaunchType: 'str', PlatformVersion: 'str', Group: 'str',
      EnableECSManagedTags: 'bool', EnableExecuteCommand: 'bool', PropagateTags: 'str', ReferenceId: 'str',
      CapacityProviderStrategy: { list: same({ CapacityProvider: 'str', Weight: 'int', Base: 'int' }) },
      PlacementConstraints: { list: same({ Type: 'str', Expression: 'str' }) },
    }).obj,
    NetworkConfiguration: ['NetworkConfiguration', {
      obj: { AwsVpcConfiguration: ['awsvpcConfiguration', same({ Subnets: 'strList', SecurityGroups: 'strList', AssignPublicIp: 'str' })] },
    }],
    PlacementStrategies: ['PlacementStrategy', { list: same({ Type: 'str', Field: 'str' }) }],
    TagList: ['Tags', { list: KEY_VALUE }],
  },
};
export const TARGET_SPEC: Spec = same({
  Id: 'str',
  Arn: 'str',
  RoleArn: 'str',
  Input: 'str',
  InputPath: 'str',
  InputTransformer: same({ InputPathsMap: 'strMap', InputTemplate: 'str' }),
  KinesisParameters: same({ PartitionKeyPath: 'str' }),
  SqsParameters: same({ MessageGroupId: 'str' }),
  BatchParameters: same({
    JobDefinition: 'str', JobName: 'str', ArrayProperties: same({ Size: 'int' }), RetryStrategy: same({ Attempts: 'int' }),
  }),
  EcsParameters: ECS_PARAMETERS,
  RedshiftDataParameters: same({
    Database: 'str', DbUser: 'str', SecretManagerArn: 'str', Sql: 'str', Sqls: 'strList', StatementName: 'str', WithEvent: 'bool',
  }),
  HttpParameters: same({ PathParameterValues: 'strList', HeaderParameters: 'strMap', QueryStringParameters: 'strMap' }),
  RunCommandParameters: same({ RunCommandTargets: { list: same({ Key: 'str', Values: 'strList' }) } }),
  SageMakerPipelineParameters: same({ PipelineParameterList: { list: same({ Name: 'str', Value: 'str' }) } }),
  AppSyncParameters: same({ GraphQLOperation: 'str' }),
  DeadLetterConfig: same({ Arn: 'str' }),
  RetryPolicy: same({ MaximumRetryAttempts: 'int', MaximumEventAgeInSeconds: 'int' }),
});

const RULE_FIELDS = ['Description', 'EventBusName', 'EventPattern', 'Name', 'RoleArn', 'ScheduleExpression', 'State', 'Targets', 'Tags'];

/** 前提リソースの論理 ID -> 種類・名前（組み込み関数の解決に使う）。 */
export class Mapper {
  readonly resources: Record<string, any>;
  readonly prereqs: Record<string, Prereq> = {};

  constructor(template: any) {
    this.resources = isObj(template?.Resources) ? template.Resources : {};
    for (const [id, res] of Object.entries(this.resources)) {
      if (!isObj(res)) throw new MapperError(`${id}: not an object`);
      only(res, ['Type', 'Properties', 'DependsOn'], id);
      if (res.Type === RULE) continue;
      const p = res.Properties ?? {};
      if (!isObj(p)) throw new MapperError(`${id}.Properties: not an object`);
      this.prereqs[id] = this.prereq(id, res.Type, p);
    }
  }

  private prereq(id: string, type: string, p: Record<string, any>): Prereq {
    const w = `${id}.Properties`;
    const strAttr = (k: string, v: unknown) => {
      const s = this.scalar(v, `${w}.${k}`);
      return typeof s === 'boolean' || typeof s === 'number' ? String(s) : s;
    };
    switch (type) {
      case QUEUE: {
        only(p, ['QueueName', 'FifoQueue', 'ContentBasedDeduplication', 'DelaySeconds', 'MessageRetentionPeriod', 'VisibilityTimeout'], w);
        const attributes: Record<string, string> = {};
        for (const k of ['FifoQueue', 'ContentBasedDeduplication', 'DelaySeconds', 'MessageRetentionPeriod', 'VisibilityTimeout']) {
          if (p[k] !== undefined) attributes[k] = strAttr(k, p[k]);
        }
        const fifo = attributes.FifoQueue === 'true';
        const name = p.QueueName !== undefined ? this.str(p.QueueName, `${w}.QueueName`) : `cdkpf-${id}${fifo ? '.fifo' : ''}`;
        return { kind: 'queue', name, ...(Object.keys(attributes).length ? { attributes } : {}) };
      }
      case TOPIC: {
        only(p, ['TopicName', 'FifoTopic', 'ContentBasedDeduplication'], w);
        const attributes: Record<string, string> = {};
        for (const k of ['FifoTopic', 'ContentBasedDeduplication']) if (p[k] !== undefined) attributes[k] = strAttr(k, p[k]);
        const fifo = attributes.FifoTopic === 'true';
        const name = p.TopicName !== undefined ? this.str(p.TopicName, `${w}.TopicName`) : `cdkpf-${id}${fifo ? '.fifo' : ''}`;
        return { kind: 'topic', name, ...(Object.keys(attributes).length ? { attributes } : {}) };
      }
      case ROLE: {
        only(p, ['AssumeRolePolicyDocument', 'RoleName', 'Description'], w);
        if (!isObj(p.AssumeRolePolicyDocument)) throw new MapperError(`${w}.AssumeRolePolicyDocument: not an object`);
        const name = p.RoleName !== undefined ? this.str(p.RoleName, `${w}.RoleName`) : `cdkpf-${id}`;
        return {
          kind: 'role',
          name,
          assumeRolePolicyDocument: JSON.stringify(this.json(p.AssumeRolePolicyDocument, `${w}.AssumeRolePolicyDocument`)),
          ...(p.Description !== undefined ? { description: this.str(p.Description, `${w}.Description`) } : {}),
        };
      }
      case BUS: {
        only(p, ['Name', 'Description'], w);
        if (p.Name === undefined) throw new MapperError(`${w}.Name: required`);
        return {
          kind: 'bus',
          name: this.str(p.Name, `${w}.Name`),
          ...(p.Description !== undefined ? { description: this.str(p.Description, `${w}.Description`) } : {}),
        };
      }
      default:
        throw new MapperError(`${id}: resource type ${type} is not mapped`);
    }
  }

  /** 前提リソースの属性（Ref は attr undefined）。 */
  private attr(id: string, attr: string | undefined, where: string): string {
    const p = this.prereqs[id];
    if (!p) throw new MapperError(`${where}: ${id} is not a queue, topic, role or event bus of the template`);
    const A = EMULATOR_ACCOUNT;
    const table: Record<string, Record<string, string>> = {
      queue: { Arn: `arn:aws:sqs:${REGION}:${A}:${p.name}`, QueueName: p.name },
      topic: { '': `arn:aws:sns:${REGION}:${A}:${p.name}`, TopicArn: `arn:aws:sns:${REGION}:${A}:${p.name}`, TopicName: p.name },
      role: { '': p.name, Arn: `arn:aws:iam::${A}:role/${p.name}` },
      bus: { '': p.name, Name: p.name, Arn: `arn:aws:events:${REGION}:${A}:event-bus/${p.name}` },
    };
    const v = table[p.kind][attr ?? ''];
    if (v === undefined) throw new MapperError(`${where}: ${attr === undefined ? 'Ref' : `attribute ${attr}`} of ${id} (${p.kind}) is not mapped`);
    return v;
  }

  private pseudo(name: string, where: string): string {
    switch (name) {
      case 'AWS::AccountId': return EMULATOR_ACCOUNT;
      case 'AWS::Region': return REGION;
      case 'AWS::Partition': return 'aws';
      case 'AWS::StackName': return STACK_NAME;
      case 'AWS::URLSuffix': return 'amazonaws.com';
      default: throw new MapperError(`${where}: pseudo parameter ${name} is not mapped`);
    }
  }

  /** 組み込み関数なら解いた文字列、そうでなければ undefined。 */
  private intrinsic(v: Record<string, any>, where: string): string | undefined {
    const keys = Object.keys(v);
    if (keys.length !== 1) return undefined;
    const [k] = keys;
    const x = v[k];
    if (k === 'Ref') {
      if (typeof x !== 'string') throw new MapperError(`${where}: Ref to a non-string`);
      return x.startsWith('AWS::') ? this.pseudo(x, where) : this.attr(x, undefined, where);
    }
    if (k === 'Fn::GetAtt') {
      const [id, a] = Array.isArray(x) ? x : typeof x === 'string' ? x.split('.') : [];
      if (typeof id !== 'string' || typeof a !== 'string') throw new MapperError(`${where}: malformed Fn::GetAtt`);
      return this.attr(id, a, where);
    }
    if (k === 'Fn::Sub') {
      if (typeof x !== 'string') throw new MapperError(`${where}: Fn::Sub with a variable map is not mapped`);
      return x.replace(/\$\{([^}!][^}]*)\}/g, (_m, name: string) => {
        if (name.startsWith('AWS::')) return this.pseudo(name, where);
        const [id, a] = name.split('.');
        return this.attr(id, a, where);
      });
    }
    if (k === 'Fn::Join') {
      if (!Array.isArray(x) || x.length !== 2 || typeof x[0] !== 'string' || !Array.isArray(x[1])) throw new MapperError(`${where}: malformed Fn::Join`);
      return x[1].map((p: unknown, i: number) => this.str(p, `${where}[${i}]`)).join(x[0]);
    }
    if (k.startsWith('Fn::') || k === 'Condition') throw new MapperError(`${where}: intrinsic ${k} is not mapped`);
    return undefined;
  }

  scalar(v: unknown, where: string): string | number | boolean {
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
    if (isObj(v)) {
      const r = this.intrinsic(v, where);
      if (r !== undefined) return r;
    }
    throw new MapperError(`${where}: not a scalar: ${JSON.stringify(v)}`);
  }

  str(v: unknown, where: string): string {
    const s = this.scalar(v, where);
    if (typeof s !== 'string') throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
    return s;
  }

  int(v: unknown, where: string): number {
    const s = this.scalar(v, where);
    if (typeof s === 'number' && Number.isInteger(s)) return s;
    if (typeof s === 'string' && /^-?\d+$/.test(s)) return Number(s);
    throw new MapperError(`${where}: not an integer: ${JSON.stringify(v)}`);
  }

  bool(v: unknown, where: string): boolean {
    const s = this.scalar(v, where);
    if (typeof s === 'boolean') return s;
    if (s === 'true' || s === 'false') return s === 'true';
    throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
  }

  /** 任意の JSON（イベントパターン、信頼ポリシー）。値の位置の組み込み関数だけ解く。 */
  json(v: unknown, where: string): unknown {
    if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
    if (Array.isArray(v)) return v.map((x, i) => this.json(x, `${where}[${i}]`));
    if (isObj(v)) {
      const r = this.intrinsic(v, where);
      if (r !== undefined) return r;
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.json(x, `${where}.${k}`)]));
    }
    throw new MapperError(`${where}: not JSON: ${String(v)}`);
  }

  typed(v: unknown, spec: Spec, where: string): unknown {
    if (spec === 'str') return this.str(v, where);
    if (spec === 'int') return this.int(v, where);
    if (spec === 'bool') return this.bool(v, where);
    if (spec === 'strList') {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => this.str(x, `${where}[${i}]`));
    }
    if (spec === 'strMap') {
      if (!isObj(v)) throw new MapperError(`${where}: not an object`);
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.str(x, `${where}.${k}`)]));
    }
    if ('list' in spec) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => this.typed(x, spec.list, `${where}[${i}]`));
    }
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    if (this.intrinsic(v, where) !== undefined) throw new MapperError(`${where}: an intrinsic where an object is expected`);
    only(v, Object.keys(spec.obj), where);
    const out: Record<string, unknown> = {};
    for (const [k, [api, s]] of Object.entries(spec.obj)) if (v[k] !== undefined) out[api] = this.typed(v[k], s, `${where}.${k}`);
    return out;
  }

  rule(id: string): RuleCall {
    const res = this.resources[id];
    const p = res.Properties ?? {};
    const w = `${id}.Properties`;
    if (!isObj(p)) throw new MapperError(`${w}: not an object`);
    only(p, RULE_FIELDS, w);
    const rule: Record<string, unknown> = { Name: p.Name !== undefined ? this.str(p.Name, `${w}.Name`) : `cdkpf-${id}` };
    for (const k of ['Description', 'EventBusName', 'RoleArn', 'ScheduleExpression', 'State']) if (p[k] !== undefined) rule[k] = this.str(p[k], `${w}.${k}`);
    if (p.EventPattern !== undefined) {
      const ep = p.EventPattern;
      if (typeof ep === 'string') rule.EventPattern = ep;
      else if (isObj(ep) && Object.keys(ep).length === 0) { /* CloudFormation は空オブジェクトを送らない（冒頭のコメント） */ } else if (isObj(ep)) rule.EventPattern = JSON.stringify(this.json(ep, `${w}.EventPattern`));
      else throw new MapperError(`${w}.EventPattern: not an object or a string`);
    }
    if (p.Tags !== undefined) rule.Tags = this.typed(p.Tags, { list: KEY_VALUE }, `${w}.Tags`);
    let targets: Record<string, unknown>[] | undefined;
    if (p.Targets !== undefined) {
      if (!Array.isArray(p.Targets)) throw new MapperError(`${w}.Targets: not a list`);
      targets = p.Targets.map((t: unknown, i: number) => this.typed(t, TARGET_SPEC, `${w}.Targets[${i}]`) as Record<string, unknown>);
    }
    return { logicalId: id, rule, ...(targets?.length ? { targets } : {}) };
  }
}

export function toApiInput(template: any): EventsApiInput {
  const m = new Mapper(template);
  const ids = Object.keys(m.resources).filter((k) => m.resources[k]?.Type === RULE);
  if (!ids.length) throw new MapperError(`no ${RULE} in the template`);
  const rules = ids.map((id) => m.rule(id));
  return { ...(Object.keys(m.prereqs).length ? { Prerequisites: m.prereqs } : {}), Rules: rules };
}

// ---------------------------------------------------------------- emulator call

interface Clients { events: EventBridgeClient; iam: IAMClient; sns: SNSClient; sqs: SQSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      events: new EventBridgeClient(clientConfig(conn)),
      iam: new IAMClient({ ...clientConfig(conn), region: 'us-east-1' }),
      sns: new SNSClient(clientConfig(conn)),
      sqs: new SQSClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

/**
 * キューの名前を呼び出しごとに一意にする（SQS は消した名前を 60 秒作らせない: QueueDeletedRecently。エミュレータも
 * 同じ）。名前そのもの・ARN の末尾・EventPattern の文字列の中の出現を置き換える（`.fifo` の前に足す）。
 */
export function uniqueQueueNames(input: EventsApiInput, hex: string): EventsApiInput {
  const renames = Object.values(input.Prerequisites ?? {}).filter((p) => p.kind === 'queue')
    .map((p) => [p.name, p.name.replace(/(\.fifo)?$/, `-${hex}$1`)] as const);
  if (!renames.length) return input;
  const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const fix = (s: string) => renames.reduce((acc, [from, to]) => acc.replace(new RegExp(`(^|:|/)${esc(from)}(?=$|")`, 'g'), `$1${to}`), s);
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return fix(v);
    if (Array.isArray(v)) return v.map(walk);
    if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]));
    return v;
  };
  return walk(input) as EventsApiInput;
}

/** EventBusName を DescribeRule が返す形（名前）にする。 */
const busName = (v: unknown): unknown => (typeof v === 'string' && v.startsWith('arn:') ? v.replace(/^.*:event-bus\//, '') : v);

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: EventsApiInput;
  try {
    input = uniqueQueueNames(toApiInput(template), randomBytes(5).toString('hex'));
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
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
    for (const [id, p] of Object.entries(input.Prerequisites ?? {})) {
      try {
        if (p.kind === 'queue') {
          const r = await c.sqs.send(new CreateQueueCommand({ QueueName: p.name, Attributes: p.attributes as any }));
          cleanup.push(() => c.sqs.send(new DeleteQueueCommand({ QueueUrl: r.QueueUrl })));
        } else if (p.kind === 'topic') {
          const r = await c.sns.send(new CreateTopicCommand({ Name: p.name, Attributes: p.attributes }));
          cleanup.push(() => c.sns.send(new DeleteTopicCommand({ TopicArn: r.TopicArn })));
        } else if (p.kind === 'role') {
          await c.iam.send(new CreateRoleCommand({ RoleName: p.name, AssumeRolePolicyDocument: p.assumeRolePolicyDocument, Description: p.description }));
          cleanup.push(() => c.iam.send(new DeleteRoleCommand({ RoleName: p.name })));
        } else {
          await c.events.send(new CreateEventBusCommand({ Name: p.name, Description: p.description }));
          cleanup.push(() => c.events.send(new DeleteEventBusCommand({ Name: p.name })));
        }
      } catch (e) {
        return fail(`prerequisite ${id}`, e);
      }
    }
    for (const r of input.Rules) {
      try {
        await c.events.send(new PutRuleCommand(r.rule as any));
      } catch (e) {
        return reject(e, `put_rule ${r.logicalId}`);
      }
      const bus = r.rule.EventBusName as string | undefined;
      const name = r.rule.Name as string;
      cleanup.push(() => c.events.send(new DeleteRuleCommand({ Name: name, EventBusName: bus })));
      if (r.targets) {
        let out;
        try {
          out = await c.events.send(new PutTargetsCommand({ Rule: name, EventBusName: bus, Targets: r.targets as any }));
        } catch (e) {
          return reject(e, `put_targets ${r.logicalId}`);
        }
        const ids = r.targets.map((t) => String(t.Id));
        cleanup.push(() => c.events.send(new RemoveTargetsCommand({ Rule: name, EventBusName: bus, Ids: [...new Set(ids)], Force: true })));
        if (out.FailedEntryCount) {
          const f = out.FailedEntries?.[0];
          return { outcome: 'rejected', errorCode: String(f?.ErrorCode ?? 'FailedEntry'), errorMessage: String(f?.ErrorMessage ?? '') };
        }
      }
    }
    // 往復: 最後に put した中身が読み戻せるか（同名のルールは後勝ちなので、名前ごとに最後のものを比べる）
    const last = new Map<string, RuleCall>();
    for (const r of input.Rules) last.set(`${r.rule.EventBusName ?? 'default'}/${r.rule.Name}`, r);
    const mismatches: string[] = [];
    for (const r of last.values()) {
      const bus = r.rule.EventBusName as string | undefined;
      try {
        const got = await c.events.send(new DescribeRuleCommand({ Name: r.rule.Name as string, EventBusName: bus }));
        const { Tags: tags, EventPattern: ep, ...sent } = r.rule;
        const want: Record<string, unknown> = { ...sent, ...(bus !== undefined ? { EventBusName: busName(bus) } : {}) };
        const have: Record<string, unknown> = { ...got };
        if (ep !== undefined) {
          want.EventPattern = parseOr(ep);
          have.EventPattern = parseOr(got.EventPattern);
        }
        mismatches.push(...subsetMismatches(canonicalJson(want), canonicalJson(have), `${r.logicalId}.`));
        if (Array.isArray(tags) && tags.length) {
          const t = await c.events.send(new ListTagsForResourceCommand({ ResourceARN: got.Arn }));
          const byKey = (xs: any[]) => [...xs].sort((a, b) => String(a.Key).localeCompare(String(b.Key)));
          mismatches.push(...subsetMismatches(canonicalJson(byKey(tags)), canonicalJson(byKey(t.Tags ?? [])), `${r.logicalId}.Tags.`));
        }
        if (r.targets) {
          const lt = await c.events.send(new ListTargetsByRuleCommand({ Rule: r.rule.Name as string, EventBusName: bus }));
          const byId = (xs: any[]) => [...xs].sort((a, b) => String(a.Id).localeCompare(String(b.Id)));
          mismatches.push(...subsetMismatches(canonicalJson(byId(r.targets)), canonicalJson(byId(lt.Targets ?? [])), `${r.logicalId}.Targets.`));
        }
      } catch (e) {
        return fail('get', e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

function parseOr(s: unknown): unknown {
  try {
    return typeof s === 'string' ? JSON.parse(s) : s;
  } catch {
    return s;
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするルール: R1、R、Rule の順、無ければテンプレートで最後のルール。 */
export function targetRule(template: any): string {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const ids = Object.keys(resources).filter((k) => resources[k]?.Type === RULE);
  if (!ids.length) throw new MapperError(`no ${RULE} in the template`);
  for (const k of ['R1', 'R', 'Rule']) if (ids.includes(k)) return k;
  return ids[ids.length - 1];
}

export function propsOf(template: any): Record<string, any> {
  const p = template.Resources[targetRule(template)].Properties;
  if (!isObj(p)) throw new MapperError('target rule has no Properties');
  return p;
}

/** 変異体が使う補助リソースの論理 ID と定義。参照されたときだけ足す。 */
export const HELPERS: Record<string, any> = {
  CdkpfQueue: { Type: QUEUE, Properties: {} },
  CdkpfFifoQueue: { Type: QUEUE, Properties: { FifoQueue: true } },
  CdkpfTopic: { Type: TOPIC, Properties: {} },
  CdkpfRole: {
    Type: ROLE,
    Properties: {
      AssumeRolePolicyDocument: {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Principal: { Service: 'events.amazonaws.com' }, Action: 'sts:AssumeRole' }],
      },
    },
  },
  CdkpfBus: { Type: BUS, Properties: { Name: 'cdkpf-emu-bus' } },
};

/** 対象ルールの Properties を props にしたテンプレート。props が参照する補助リソースを足し、使われなくなった補助は消す。 */
export function withProps(template: any, props: Record<string, any>): any {
  const t = clone(template);
  const id = targetRule(template);
  t.Resources[id].Properties = clone(props);
  const text = JSON.stringify(props);
  for (const [h, def] of Object.entries(HELPERS)) {
    const used = text.includes(`"${h}"`) || text.includes(`\${${h}`) || (h === 'CdkpfBus' && text.includes('"cdkpf-emu-bus"'));
    if (used && !t.Resources[h]) t.Resources[h] = clone(def);
    if (!used && t.Resources[h]) delete t.Resources[h];
  }
  if (t.Resources.CdkpfBus && props.EventBusName === 'cdkpf-emu-bus') t.Resources[id].DependsOn = 'CdkpfBus';
  return t;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const LAMBDA = { 'Fn::Sub': 'arn:aws:lambda:us-east-1:${AWS::AccountId}:function:F' };
const ROLE_ARN = { 'Fn::GetAtt': ['CdkpfRole', 'Arn'] };
const QUEUE_ARN = { 'Fn::GetAtt': ['CdkpfQueue', 'Arn'] };
const FIFO_ARN = { 'Fn::GetAtt': ['CdkpfFifoQueue', 'Arn'] };
const TOPIC_ARN = { Ref: 'CdkpfTopic' };
const ECS_CLUSTER = { 'Fn::Sub': 'arn:aws:ecs:us-east-1:${AWS::AccountId}:cluster/C' };
const TASK_DEF = { 'Fn::Sub': 'arn:aws:ecs:us-east-1:${AWS::AccountId}:task-definition/T:1' };
const subnets = (n: number) => Array.from({ length: n }, (_, i) => `subnet-${i.toString(16).padStart(16, '0')}`);
const sgs = (n: number) => Array.from({ length: n }, (_, i) => `sg-${i.toString(16).padStart(17, '0')}`);

/** detail.x に置く値（マッチャー 1 つ、または配列そのものの置き換え）。 */
export const MATCHERS: unknown[] = [
  // 素の値
  'a', '', 1, 0, -1, 1.5, true, false, null, 5e9, 5000000001,
  // 演算子
  { prefix: 'a' }, { prefix: '' }, { prefix: 1 }, { prefix: ['a'] }, { prefix: { 'equals-ignore-case': 'a' } }, { prefix: { 'equals-ignore-case': 1 } },
  { suffix: 'a' }, { suffix: '' }, { suffix: 1 }, { suffix: { 'equals-ignore-case': 'a' } },
  { 'equals-ignore-case': 'A' }, { 'equals-ignore-case': '' }, { 'equals-ignore-case': ['A'] }, { 'equals-ignore-case': 1 },
  { wildcard: 'a*b' }, { wildcard: '*' }, { wildcard: 'a**b' }, { wildcard: '' }, { wildcard: 'a\\*b' }, { wildcard: 1 }, { wildcard: ['a*'] },
  { 'anything-but': 'a' }, { 'anything-but': ['a', 'b'] }, { 'anything-but': [] }, { 'anything-but': 1 }, { 'anything-but': [1, 2] }, { 'anything-but': ['a', 1] },
  { 'anything-but': { prefix: 'a' } }, { 'anything-but': { prefix: '' } }, { 'anything-but': { suffix: 'a' } }, { 'anything-but': { 'equals-ignore-case': 'a' } },
  { 'anything-but': { 'equals-ignore-case': ['a', 'b'] } }, { 'anything-but': { wildcard: 'a*' } }, { 'anything-but': { prefix: ['a'] } },
  { 'anything-but': { 'anything-but': 'a' } }, { 'anything-but': { numeric: ['>', 0] } }, { 'anything-but': { exists: true } }, { 'anything-but': null }, { 'anything-but': true },
  { numeric: ['>', 0] }, { numeric: ['>', 0, '<', 5] }, { numeric: ['=', 5] }, { numeric: ['>=', 0, '<=', 5] }, { numeric: ['<', 5, '>', 0] },
  { numeric: ['>', 5, '<', 1] }, { numeric: ['>', 1, '<', 1] }, { numeric: ['>=', 1, '<=', 1] }, { numeric: ['>', 0, '>', 1] }, { numeric: ['>'] }, { numeric: ['>', 'a'] },
  { numeric: [] }, { numeric: ['!=', 1] }, { numeric: ['=', 5, '<', 6] }, { numeric: ['>', 5e9] }, { numeric: ['>', 5000000001] }, { numeric: ['>', -5e9] }, { numeric: ['<', -5000000001] },
  { numeric: ['>', 0, '<', 5, '<', 6] }, { numeric: 5 }, { numeric: ['>', 0.000001] }, { numeric: ['>', 1e-7] },
  { exists: true }, { exists: false }, { exists: 'true' }, { exists: 1 }, { exists: null },
  { cidr: '10.0.0.0/24' }, { cidr: '10.0.0.0/32' }, { cidr: '10.0.0.0/33' }, { cidr: '10.0.0.0' }, { cidr: 'abc' }, { cidr: '2001:db8::/32' }, { cidr: '2001:db8::/129' }, { cidr: 1 },
  // 演算子の形
  {}, { startsWith: 'a' }, { contains: 'a' }, { prefix: 'a', suffix: 'b' }, { exists: true, prefix: 'a' }, { 'anything-but': 'a', prefix: 'b' },
  { Prefix: 'a' }, { 'equals-ignore-case': 'a', prefix: 'a' },
];

/** detail.x の配列そのもの。 */
export const VALUE_LISTS: unknown[] = [
  [], ['a', 'a'], ['a', 1, true, null], [['a']], [{ prefix: 'a' }, 'b'], [{ exists: true }, 'a'], [{ exists: false }, { exists: true }],
  Array.from({ length: 100 }, (_, i) => `v${i}`), [{ numeric: ['>', 0] }, { numeric: ['<', -1] }], ['a'.repeat(2000)],
];

/** パターン全体の置き換え。 */
export const PATTERNS: unknown[] = [
  { source: ['cdkpf.test'] },
  { 'detail-type': ['x'] },
  { detail: { x: ['a'] } },
  { source: 'cdkpf.test' },
  { source: [] },
  { source: ['cdkpf.test'], detail: {} },
  { source: ['cdkpf.test'], detail: { x: {} } },
  { source: ['cdkpf.test'], detail: { x: 'a' } },
  { source: ['cdkpf.test'], detail: { x: 1 } },
  { source: ['cdkpf.test'], detail: { x: null } },
  { source: ['cdkpf.test'], detail: { x: { y: { z: ['a'] } } } },
  { source: ['cdkpf.test'], detail: { 'x.y': ['a'] } },
  { source: ['cdkpf.test'], detail: { '': ['a'] } },
  { source: ['cdkpf.test'], account: ['123456789012'], region: ['us-east-1'], resources: ['arn:aws:s3:::b'], id: ['1'], time: ['t'], version: ['0'] },
  { source: ['cdkpf.test'], unknownTopLevel: ['a'] },
  { source: [{ prefix: 'aws.' }] },
  { source: [{ 'anything-but': 'aws.events' }] },
  { $or: [{ source: ['a'] }, { 'detail-type': ['b'] }] },
  { $or: [{ source: ['a'] }] },
  { $or: [] },
  { $or: [{}] },
  { $or: { source: ['a'] } },
  { $or: ['a'] },
  { source: ['cdkpf.test'], detail: { $or: [{ x: ['1'] }, { y: ['2'] }] } },
  { source: ['cdkpf.test'], detail: { $or: [{ x: ['1'] }, { y: ['2'] }], z: ['3'] } },
  { source: ['cdkpf.test'], detail: { $or: [{ x: ['1'] }, { $or: [{ y: ['2'] }, { z: ['3'] }] }] } },
  { source: ['cdkpf.test'], detail: { $or: [{ x: ['1'] }, { x: ['1'] }] } },
  { source: ['cdkpf.test'], $or: [{ detail: { x: ['1'] } }, { 'detail-type': ['2'] }] },
  { source: ['cdkpf.test'], detail: { $and: [{ x: ['1'] }] } },
  { source: ['cdkpf.test'], detail: { x: [{ exists: false }] } },
  { source: [{ exists: false }] },
  { source: [{ exists: true }] },
  { source: ['cdkpf.test'], detail: { x: [{ numeric: ['>', 0] }], y: [{ cidr: '10.0.0.0/8' }], z: [{ wildcard: '*a*' }] } },
  // 大きさ: 2048 文字前後（API の EventPattern は 4096 文字まで）
  { source: ['cdkpf.test'], detail: { x: ['a'.repeat(4000)] } },
  { source: ['cdkpf.test'], detail: { x: ['a'.repeat(4096)] } },
];

/** 文字列のまま送る EventPattern。 */
export const PATTERN_STRINGS = ['{"source":["a"]}', 'not json', '[]', '"a"', '1', 'null', '{"source":["a"],}', ''];

function* gPattern(base: Props): Gen {
  const withPattern = (p: unknown): Props => ({ ...clone(base), EventPattern: clone(p) });
  for (const p of PATTERNS) yield ['pattern', withPattern(p)];
  for (const m of MATCHERS) yield ['pattern-matcher', withPattern({ source: ['cdkpf.test'], detail: { x: [m] } })];
  for (const l of VALUE_LISTS) yield ['pattern-list', withPattern({ source: ['cdkpf.test'], detail: { x: l } })];
  for (const s of PATTERN_STRINGS) yield ['pattern-string', withPattern(s)];
  // anything-but の中身をトップレベルの source に
  for (const m of MATCHERS.slice(11, 60)) yield ['pattern-source', withPattern({ source: [m] })];
}

export const SCHEDULES = [
  'rate(1 minute)', 'rate(1 minutes)', 'rate(2 minute)', 'rate(5 minutes)', 'rate(0 minutes)', 'rate(-1 minutes)', 'rate(1 hour)', 'rate(2 hours)',
  'rate(1 day)', 'rate(7 days)', 'rate(30 seconds)', 'rate(1 week)', 'rate(1.5 hours)', 'rate(5)', 'rate(minutes)', 'rate( 5 minutes)', 'rate(5 Minutes)',
  'cron(0 20 * * ? *)', 'cron(0 20 * * * *)', 'cron(0 20 ? * * *)', 'cron(0 20 ? * ? *)', 'cron(0 20 ? * MON-FRI *)', 'cron(0 20 ? * MON,WED *)', 'cron(0/15 * * * ? *)',
  'cron(59 23 31 12 ? 2199)', 'cron(60 0 * * ? *)', 'cron(0 24 * * ? *)', 'cron(0 0 0 * ? *)', 'cron(0 0 32 * ? *)', 'cron(0 0 * 0 ? *)', 'cron(0 0 * 13 ? *)',
  'cron(0 0 ? * 0 *)', 'cron(0 0 ? * 7 *)', 'cron(0 0 ? * 8 *)', 'cron(0 0 ? * SUN *)', 'cron(0 0 ? * SUN-SAT *)',
  'cron(0 0 L * ? *)', 'cron(0 0 L-2 * ? *)', 'cron(0 0 LW * ? *)', 'cron(0 0 15W * ? *)', 'cron(0 0 ? * 6L *)', 'cron(0 0 ? * L *)',
  'cron(0 0 ? * 2#1 *)', 'cron(0 0 ? * 2#5 *)', 'cron(0 0 ? * 2#6 *)', 'cron(0 0 ? * 8#1 *)', 'cron(0 0 1#2 * ? *)',
  'cron(0 0 * JAN ? *)', 'cron(0 0 * JAN-DEC ? *)', 'cron(0 0 * FOO ? *)', 'cron(0 0 1 1 ? 1969)', 'cron(0 0 1 1 ? 1970)', 'cron(0 0 1 1 ? 2199)', 'cron(0 0 1 1 ? 2200)',
  'cron(0 0 1 1 ?)', 'cron(0 0 1 1 ? * *)', 'cron(* * * * ? *)', 'cron(0 0 1-5/2 * ? *)', 'cron(0 0 5-1 * ? *)', 'cron(0 0 ? * MON-SUN *)', 'cron(0 0 ? * FRI-MON *)',
  'cron(0 0 1 * MON *)', 'cron(0 0 ? * ? *)', 'cron(0 0 * * ? 2030-2025)',
  'at(2030-01-01T00:00:00)', 'cron(0 0 1 1 ? 2030)', '', 'rate(1 minute) ', 'RATE(5 minutes)',
];

function* gSchedule(base: Props): Gen {
  const b: Props = { ...clone(base) };
  delete b.EventPattern;
  for (const s of SCHEDULES) yield ['schedule', { ...b, ScheduleExpression: s }];
  yield ['schedule-with-pattern', { ...b, ScheduleExpression: 'rate(5 minutes)', EventPattern: { source: ['cdkpf.test'] } }];
  yield ['schedule-custom-bus', { ...b, ScheduleExpression: 'rate(5 minutes)', EventBusName: 'cdkpf-emu-bus' }];
  yield ['schedule-custom-bus', { ...b, ScheduleExpression: 'rate(5 minutes)', EventBusName: 'default' }];
  yield ['schedule-custom-bus', { ...b, ScheduleExpression: 'rate(5 minutes)', EventBusName: { 'Fn::GetAtt': ['CdkpfBus', 'Arn'] } }];
}

function* gRule(base: Props): Gen {
  for (const k of Object.keys(base)) { const c = clone(base); delete c[k]; yield ['omission', c]; }
  for (const s of ['ENABLED', 'DISABLED', 'ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS', 'enabled', '', 'PAUSED']) yield ['state', { ...clone(base), State: s }];
  for (const n of ['a'.repeat(64), 'a'.repeat(65), 'a.b-c_d', 'a/b', 'a b', '', 'a:b', 'AWS-x', 'aws.x']) yield ['name', { ...clone(base), Name: n }];
  for (const d of ['', 'a'.repeat(512), 'a'.repeat(513)]) yield ['description', { ...clone(base), Description: d }];
  for (const b of ['default', 'cdkpf-emu-bus', 'cdkpf-nonexistent-bus', { 'Fn::GetAtt': ['CdkpfBus', 'Arn'] }, { Ref: 'CdkpfBus' }, 'arn:aws:events:us-east-1:111111111111:event-bus/x', '', 'aws.partner/x']) {
    yield ['event-bus', { ...clone(base), EventBusName: b }];
  }
  for (const r of [ROLE_ARN, 'not-an-arn', 'arn:aws:iam::111111111111:role/x']) yield ['rule-role', { ...clone(base), RoleArn: r }];
  yield ['tags', { ...clone(base), Tags: [{ Key: 'k', Value: 'v' }] }];
  yield ['tags', { ...clone(base), Tags: [{ Key: 'aws:k', Value: 'v' }] }];
  yield ['tags', { ...clone(base), Tags: [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }] }];
  yield ['tags', { ...clone(base), Tags: [{ Key: 'k'.repeat(129), Value: 'v' }] }];
}

/** 対象ルールの最初のターゲットを t に替える。 */
function withTarget(base: Props, t: Props): Props {
  const c = clone(base);
  const ts = Array.isArray(c.Targets) && c.Targets.length ? c.Targets : [{ Id: 't1', Arn: LAMBDA }];
  ts[0] = t;
  c.Targets = ts;
  return c;
}

/** 第 1 ターゲットの項目を 1 つずつ足す・替える・外す。 */
function* gTargetFields(base: Props): Gen {
  const t0: Props = Array.isArray(base.Targets) && base.Targets.length ? base.Targets[0] : { Id: 't1', Arn: LAMBDA };
  for (const k of Object.keys(t0)) { const t = clone(t0); delete t[k]; yield ['target-omission', withTarget(base, t)]; }
  const vals: Record<string, unknown[]> = {
    Id: ['a'.repeat(64), 'a'.repeat(65), 'a.b-c_d', 'a b', 'a/b', ''],
    Input: ['{}', '"s"', '1', '[]', 'null', 'not json', '', '{"a":1}{', JSON.stringify({ a: 'x'.repeat(8180) }), JSON.stringify({ a: 'x'.repeat(8186) })],
    InputPath: ['$.detail', '$', '$.detail.x[0]', '$.detail..x', '$.detail.*', 'detail', '', "$.detail['x']", '$.' + 'a'.repeat(254), '$.' + 'a'.repeat(255)],
    DeadLetterConfig: [{ Arn: QUEUE_ARN }, { Arn: FIFO_ARN }, { Arn: TOPIC_ARN }, { Arn: 'arn:aws:sqs:us-west-2:000000000000:q' }, { Arn: 'arn:aws:sqs:us-east-1:111111111111:q' }, { Arn: 'not-an-arn' }, {}],
    RetryPolicy: [
      { MaximumRetryAttempts: 0 }, { MaximumRetryAttempts: 185 }, { MaximumRetryAttempts: 186 }, { MaximumRetryAttempts: -1 },
      { MaximumEventAgeInSeconds: 59 }, { MaximumEventAgeInSeconds: 60 }, { MaximumEventAgeInSeconds: 86400 }, { MaximumEventAgeInSeconds: 86401 }, {},
    ],
    RoleArn: [ROLE_ARN, 'not-an-arn', 'arn:aws:iam::111111111111:role/x', ''],
    Arn: [LAMBDA, QUEUE_ARN, FIFO_ARN, TOPIC_ARN, 'not-an-arn', '', 'arn:aws:lambda:us-west-2:000000000000:function:F', 'arn:aws:events:us-east-1:000000000000:event-bus/default'],
  };
  for (const [k, vs] of Object.entries(vals)) for (const v of vs) yield [`target-${k}`, withTarget(base, { ...clone(t0), [k]: clone(v) })];
}

/** ターゲットの種類ごとの最小形と、その上の 1 項目変異（パラメータの要否・組み合わせ・範囲）。 */
export const TARGET_KINDS: Record<string, Props> = {
  lambda: { Id: 't1', Arn: LAMBDA },
  sqs: { Id: 't1', Arn: QUEUE_ARN },
  sqsFifo: { Id: 't1', Arn: FIFO_ARN, SqsParameters: { MessageGroupId: 'g' } },
  sns: { Id: 't1', Arn: TOPIC_ARN },
  kinesis: { Id: 't1', Arn: { 'Fn::Sub': 'arn:aws:kinesis:us-east-1:${AWS::AccountId}:stream/s' }, RoleArn: ROLE_ARN, KinesisParameters: { PartitionKeyPath: '$.detail.k' } },
  ecs: { Id: 't1', Arn: ECS_CLUSTER, RoleArn: ROLE_ARN, EcsParameters: { TaskDefinitionArn: TASK_DEF } },
  batch: { Id: 't1', Arn: { 'Fn::Sub': 'arn:aws:batch:us-east-1:${AWS::AccountId}:job-queue/JQ' }, RoleArn: ROLE_ARN, BatchParameters: { JobDefinition: 'jd', JobName: 'jn' } },
  redshift: { Id: 't1', Arn: { 'Fn::Sub': 'arn:aws:redshift:us-east-1:${AWS::AccountId}:cluster:c1' }, RoleArn: ROLE_ARN, RedshiftDataParameters: { Database: 'db', DbUser: 'u', Sql: 'select 1' } },
  logs: { Id: 't1', Arn: { 'Fn::Sub': 'arn:aws:logs:us-east-1:${AWS::AccountId}:log-group:/aws/events/x' } },
  sfn: { Id: 't1', Arn: { 'Fn::Sub': 'arn:aws:states:us-east-1:${AWS::AccountId}:stateMachine:S' }, RoleArn: ROLE_ARN },
  ssm: { Id: 't1', Arn: 'arn:aws:ssm:us-east-1::document/AWS-RunShellScript', RoleArn: ROLE_ARN, RunCommandParameters: { RunCommandTargets: [{ Key: 'InstanceIds', Values: ['i-0123456789abcdef0'] }] } },
  bus: { Id: 't1', Arn: 'arn:aws:events:us-east-1:111111111111:event-bus/default', RoleArn: ROLE_ARN },
  apigw: { Id: 't1', Arn: { 'Fn::Sub': 'arn:aws:execute-api:us-east-1:${AWS::AccountId}:abc123/prod/GET/x' }, HttpParameters: { PathParameterValues: [], HeaderParameters: { h: 'v' } } },
  sagemaker: { Id: 't1', Arn: { 'Fn::Sub': 'arn:aws:sagemaker:us-east-1:${AWS::AccountId}:pipeline/p' }, RoleArn: ROLE_ARN, SageMakerPipelineParameters: { PipelineParameterList: [{ Name: 'n', Value: 'v' }] } },
  firehose: { Id: 't1', Arn: { 'Fn::Sub': 'arn:aws:firehose:us-east-1:${AWS::AccountId}:deliverystream/d' }, RoleArn: ROLE_ARN },
};

const PARAM_BLOCKS: Record<string, unknown> = {
  SqsParameters: { MessageGroupId: 'g' },
  KinesisParameters: { PartitionKeyPath: '$.detail.k' },
  EcsParameters: { TaskDefinitionArn: TASK_DEF },
  BatchParameters: { JobDefinition: 'jd', JobName: 'jn' },
  RedshiftDataParameters: { Database: 'db', Sql: 'select 1' },
  HttpParameters: { HeaderParameters: { h: 'v' } },
  RunCommandParameters: { RunCommandTargets: [{ Key: 'InstanceIds', Values: ['i-0123456789abcdef0'] }] },
  SageMakerPipelineParameters: { PipelineParameterList: [] },
};

const ECS_VARIANTS: Props[] = [
  { TaskCount: 0 }, { TaskCount: 1 }, { TaskCount: 10 }, { TaskCount: 11 },
  { LaunchType: 'EC2' }, { LaunchType: 'EXTERNAL' }, { LaunchType: 'FARGATE' }, { LaunchType: 'fargate' },
  { LaunchType: 'FARGATE', NetworkConfiguration: { AwsVpcConfiguration: { Subnets: subnets(1) } } },
  { LaunchType: 'FARGATE', NetworkConfiguration: { AwsVpcConfiguration: { Subnets: subnets(16), SecurityGroups: sgs(5) } } },
  { LaunchType: 'FARGATE', NetworkConfiguration: { AwsVpcConfiguration: { Subnets: subnets(17) } } },
  { LaunchType: 'FARGATE', NetworkConfiguration: { AwsVpcConfiguration: { Subnets: subnets(1), SecurityGroups: sgs(6) } } },
  { LaunchType: 'FARGATE', NetworkConfiguration: { AwsVpcConfiguration: { Subnets: [] } } },
  { LaunchType: 'FARGATE', NetworkConfiguration: { AwsVpcConfiguration: { Subnets: subnets(1), AssignPublicIp: 'ENABLED' } } },
  { LaunchType: 'FARGATE', NetworkConfiguration: { AwsVpcConfiguration: { Subnets: subnets(1), AssignPublicIp: 'yes' } } },
  { LaunchType: 'FARGATE', PlatformVersion: 'LATEST', NetworkConfiguration: { AwsVpcConfiguration: { Subnets: subnets(1) } } },
  { LaunchType: 'EC2', PlatformVersion: 'LATEST' },
  { LaunchType: 'EC2', NetworkConfiguration: { AwsVpcConfiguration: { Subnets: subnets(1), AssignPublicIp: 'ENABLED' } } },
  { LaunchType: 'EC2', NetworkConfiguration: { AwsVpcConfiguration: { Subnets: subnets(1), AssignPublicIp: 'DISABLED' } } },
  { CapacityProviderStrategy: [{ CapacityProvider: 'FARGATE', Weight: 1 }] },
  { CapacityProviderStrategy: [{ CapacityProvider: 'FARGATE', Weight: 1 }], LaunchType: 'FARGATE' },
  { CapacityProviderStrategy: Array.from({ length: 7 }, (_, i) => ({ CapacityProvider: `cp${i}` })) },
  { CapacityProviderStrategy: [{ CapacityProvider: 'cp', Weight: 1001 }] }, { CapacityProviderStrategy: [{ CapacityProvider: 'cp', Base: 100001 }] },
  { PlacementConstraints: Array.from({ length: 10 }, () => ({ Type: 'distinctInstance' })) },
  { PlacementConstraints: Array.from({ length: 11 }, () => ({ Type: 'distinctInstance' })) },
  { PlacementConstraints: [{ Type: 'memberOf' }] }, { PlacementConstraints: [{ Type: 'bogus' }] },
  { PlacementStrategies: Array.from({ length: 5 }, () => ({ Type: 'random' })) },
  { PlacementStrategies: Array.from({ length: 6 }, () => ({ Type: 'random' })) },
  { PlacementStrategies: [{ Type: 'spread' }] }, { PlacementStrategies: [{ Type: 'bogus' }] },
  { PropagateTags: 'TASK_DEFINITION' }, { PropagateTags: 'SERVICE' },
  { ReferenceId: 'a'.repeat(1024) }, { ReferenceId: 'a'.repeat(1025) },
  { Group: 'a'.repeat(255) }, { Group: 'a'.repeat(256) },
  { TagList: [{ Key: 'k', Value: 'v' }] }, { EnableECSManagedTags: true }, { EnableExecuteCommand: true },
  { TaskDefinitionArn: 'not-an-arn' }, { TaskDefinitionArn: { 'Fn::Sub': 'arn:aws:ecs:us-west-2:${AWS::AccountId}:task-definition/T:1' } },
  { TaskDefinitionArn: { 'Fn::Sub': 'arn:aws:ecs:us-east-1:${AWS::AccountId}:task-definition/T' } },
];

function* gTargetKinds(): Gen {
  for (const [kind, t] of Object.entries(TARGET_KINDS)) {
    yield [`kind-${kind}`, { Targets: [clone(t)] }];
    // パラメータの要否
    for (const k of Object.keys(t)) if (k.endsWith('Parameters') || k === 'RoleArn') { const c = clone(t); delete c[k]; yield [`kind-omission-${kind}`, { Targets: [c] }]; }
    // 種類に合わないパラメータ
    for (const [k, v] of Object.entries(PARAM_BLOCKS)) if (!(k in t)) yield [`kind-param-${kind}`, { Targets: [{ ...clone(t), [k]: clone(v) }] }];
  }
  for (const v of ECS_VARIANTS) {
    yield ['ecs', { Targets: [{ ...clone(TARGET_KINDS.ecs), EcsParameters: { TaskDefinitionArn: TASK_DEF, ...clone(v) } }] }];
  }
  const batch = (b: Props) => ({ Targets: [{ ...clone(TARGET_KINDS.batch), BatchParameters: { JobDefinition: 'jd', JobName: 'jn', ...b } }] });
  for (const s of [1, 2, 10000, 10001, 0]) yield ['batch', batch({ ArrayProperties: { Size: s } })];
  for (const a of [0, 1, 10, 11]) yield ['batch', batch({ RetryStrategy: { Attempts: a } })];
  yield ['batch', batch({ ArrayProperties: {} })];
  yield ['batch', batch({ JobName: '' })];
  yield ['batch', batch({ JobName: 'a'.repeat(128) })];
  yield ['batch', batch({ JobName: 'a'.repeat(129) })];
  yield ['batch', batch({ JobName: 'a b' })];
  const rs = (r: Props) => ({ Targets: [{ ...clone(TARGET_KINDS.redshift), RedshiftDataParameters: { Database: 'db', ...r } }] });
  for (const r of [
    { Sql: 'select 1' }, { Sqls: ['select 1'] }, { Sql: 'select 1', Sqls: ['select 1'] }, {}, { Sqls: [] }, { Sqls: Array.from({ length: 40 }, () => 'select 1') },
    { Sqls: Array.from({ length: 41 }, () => 'select 1') }, { Sql: '' }, { Sql: 'select 1', DbUser: 'u' },
    { Sql: 'select 1', SecretManagerArn: { 'Fn::Sub': 'arn:aws:secretsmanager:us-east-1:${AWS::AccountId}:secret:x-AbCdEf' } },
    { Sql: 'select 1', DbUser: 'u', SecretManagerArn: { 'Fn::Sub': 'arn:aws:secretsmanager:us-east-1:${AWS::AccountId}:secret:x-AbCdEf' } },
    { Sql: 'select 1', SecretManagerArn: 'not-an-arn' }, { Sql: 'select 1', StatementName: 'a'.repeat(500) }, { Sql: 'select 1', StatementName: 'a'.repeat(501) },
    { Sql: 'select 1', WithEvent: true }, { Sql: 'select 1', Database: '' },
  ]) yield ['redshift', rs(r)];
  const ssm = (targets: unknown) => ({ Targets: [{ ...clone(TARGET_KINDS.ssm), RunCommandParameters: { RunCommandTargets: targets } }] });
  for (const rt of [
    [{ Key: 'InstanceIds', Values: Array.from({ length: 50 }, (_, i) => `i-${i.toString(16).padStart(17, '0')}`) }],
    [{ Key: 'InstanceIds', Values: Array.from({ length: 51 }, (_, i) => `i-${i.toString(16).padStart(17, '0')}`) }],
    [{ Key: 'tag:Name', Values: ['x'] }], [{ Key: 'bogus', Values: ['x'] }], [{ Key: 'InstanceIds', Values: [] }], [],
    Array.from({ length: 5 }, () => ({ Key: 'tag:Name', Values: ['x'] })), Array.from({ length: 6 }, () => ({ Key: 'tag:Name', Values: ['x'] })),
  ]) yield ['ssm', ssm(rt)];
  for (const g of ['', 'g', 'a'.repeat(128), 'a'.repeat(129)]) yield ['sqs-fifo', { Targets: [{ ...clone(TARGET_KINDS.sqsFifo), SqsParameters: { MessageGroupId: g } }] }];
  for (const p of ['', '$.detail.k', 'detail.k', '$', '$.' + 'a'.repeat(254), '$.' + 'a'.repeat(255)]) {
    yield ['kinesis', { Targets: [{ ...clone(TARGET_KINDS.kinesis), KinesisParameters: { PartitionKeyPath: p } }] }];
  }
  const sm = (l: unknown) => ({ Targets: [{ ...clone(TARGET_KINDS.sagemaker), SageMakerPipelineParameters: { PipelineParameterList: l } }] });
  for (const n of [0, 200, 201]) yield ['sagemaker', sm(Array.from({ length: n }, (_, i) => ({ Name: `n${i}`, Value: 'v' })))];
  yield ['sagemaker', sm([{ Name: 'a b', Value: 'v' }])];
  const http = (h: Props) => ({ Targets: [{ ...clone(TARGET_KINDS.apigw), HttpParameters: h }] });
  for (const h of [{ PathParameterValues: ['a'] }, { PathParameterValues: ['a', 'b'] }, { HeaderParameters: { 'a b': 'v' } }, { QueryStringParameters: { q: 'v' } }, {}]) yield ['http', http(h)];
  // ターゲット数・Id の重複
  for (const n of [0, 1, 5, 6]) yield ['target-count', { Targets: Array.from({ length: n }, (_, i) => ({ Id: `t${i}`, Arn: LAMBDA })) }];
  yield ['target-duplicate', { Targets: [{ Id: 't1', Arn: LAMBDA }, { Id: 't1', Arn: QUEUE_ARN }] }];
  yield ['target-duplicate', { Targets: [{ Id: 't1', Arn: LAMBDA }, { Id: 't2', Arn: LAMBDA }] }];
}

/** Input / InputPath / InputTransformer。 */
function* gInput(): Gen {
  const tr = (x: Props) => ({ Targets: [{ Id: 't1', Arn: LAMBDA, InputTransformer: x }] });
  const map = (n: number, f = (i: number) => `k${i}`) => Object.fromEntries(Array.from({ length: n }, (_, i) => [f(i), `$.detail.k${i}`]));
  const tpls: [Props, string][] = [
    [{}, '"<aws.events.rule-arn>"'], [{}, '"<aws.events.rule-name>"'], [{}, '"<aws.events.event.ingestion-time>"'], [{}, '{"e": <aws.events.event>}'],
    [{}, '"<aws.events.event>"'], [{}, '{"e": <aws.events.event.json>}'], [{}, '"<aws.events.event.json>"'], [{}, '<aws.events.event.json>'],
    [{}, '"<aws.events.bogus>"'], [{}, '"<undeclared>"'], [{}, ''], [{}, 'plain text'], [{}, '"a"'], [{}, '{"a": 1}'], [{}, '{"a": }'],
    [{ k: '$.detail' }, '"<k>"'], [{ k: '$.detail' }, '{"k": <k>}'], [{ k: '$.detail' }, '{"k": "<k>"}'], [{ k: '$.detail' }, '"<k> <k>"'], [{ k: '$.detail' }, '"none"'],
    [{ k: 'detail' }, '"<k>"'], [{ k: '' }, '"<k>"'], [{ k: '$' }, '"<k>"'], [{ k: "$.detail['x']" }, '"<k>"'], [{ k: '$.detail.x[0]' }, '"<k>"'], [{ k: '$.detail..x' }, '"<k>"'],
    [{ 'a b': '$.detail' }, '"<a b>"'], [{ 'a.b': '$.detail' }, '"<a.b>"'], [{ 'a-b_c': '$.detail' }, '"<a-b_c>"'], [{ '': '$.detail' }, '"x"'],
    [{ 'aws.events.rule-arn': '$.detail' }, '"<aws.events.rule-arn>"'], [{ 'aws.x': '$.detail' }, '"<aws.x>"'], [{ AWS: '$.detail' }, '"<AWS>"'],
    [map(100), '"x"'], [map(101), '"x"'], [{ k: '$.' + 'a'.repeat(254) }, '"<k>"'], [{ k: '$.' + 'a'.repeat(255) }, '"<k>"'],
    [{}, '"' + 'a'.repeat(8190) + '"'], [{}, '"' + 'a'.repeat(8191) + '"'],
  ];
  for (const [m, t] of tpls) yield ['input-transformer', tr(Object.keys(m).length ? { InputPathsMap: m, InputTemplate: t } : { InputTemplate: t })];
  yield ['input-transformer', tr({ InputPathsMap: { k: '$.detail' } })];
  const both = (x: Props) => ({ Targets: [{ Id: 't1', Arn: LAMBDA, ...x }] });
  yield ['input-exclusive', both({ Input: '{}', InputPath: '$.detail' })];
  yield ['input-exclusive', both({ Input: '{}', InputTransformer: { InputTemplate: '"x"' } })];
  yield ['input-exclusive', both({ InputPath: '$.detail', InputTransformer: { InputTemplate: '"x"' } })];
  yield ['input-exclusive', both({ Input: '', InputPath: '$.detail' })];
}

const GENERIC = [gRule];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-events-';
/** このファミリーが受け持つルール（AWS::Events::Rule が主語のもの）。 */
export const RULE_IDS = [
  'input-path-jsonpath', 'input-template-json', 'input-transformer-json-var', 'input-transformer-limits', 'input-transformer-placeholders',
  'pattern-empty', 'pattern-empty-array', 'pattern-operator', 'pattern-or-exclusive', 'pattern-scalar-value',
  'rule-cron-fields', 'rule-name-duplicate', 'rule-schedule-default-bus', 'rule-state-enum', 'target-arn-format',
  'target-batch-parameters', 'target-dlq', 'target-ecs-fargate-network-mode', 'target-ecs-parameters', 'target-ecs-task-definition-region',
  'target-id-duplicate', 'target-input-exclusive', 'target-input-json', 'target-lambda-permission', 'target-parameters-mismatch',
  'target-http-header-name', 'target-parameters-required', 'target-redshift-parameters', 'target-role-required', 'target-role-trust',
  'target-sqs-message-group-id',
].map((s) => `${P}${s}`);

export const eventsRule: ApiFamily = {
  name: 'events-rule',
  resourceTypes: [RULE, QUEUE, TOPIC, ROLE, BUS],
  selectRules: (ids) => ids.filter((id) => RULE_IDS.includes(id)).sort(),
  translationLoss: {
    // PutRule は同名のルールを上書きする（作成と更新が同じ API）。CloudFormation は同じテンプレートの 2 つのリソースが
    // 同じ物理名を持つことを、API を呼ぶ前に拒否する。API の入力にこの区別は無い
    [`${P}rule-name-duplicate`]: 'PutRule creates or updates: a second rule with the same name overwrites the first, while CloudFormation rejects two resources with the same physical id before calling the API',
  },
  notApplicable: {
    // fail はデプロイ後の実行（ターゲットの呼び出し）でしか出ない。fixture はプローブのカスタムリソースで測る
    [`${P}target-ecs-fargate-network-mode`]: 'the failure shows only when the rule invokes the ECS target (the fixture measures it with a probe custom resource); PutTargets accepts any task definition',
    [`${P}target-lambda-permission`]: 'the failure shows only when the rule invokes the function (the fixture measures it with a probe custom resource); PutTargets does not check the function policy',
    [`${P}target-role-trust`]: 'the failure shows only when the rule assumes the role to invoke the target (the fixture measures it with a probe custom resource); PutTargets does not check the trust policy',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    const base = propsOf(pass);
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const aspect = ruleId.slice(P.length);
    const gens: ((b: Props) => Gen)[] = [...GENERIC];
    if (aspect.startsWith('pattern-')) gens.push(gPattern);
    if (aspect.startsWith('rule-')) gens.push(gSchedule);
    if (aspect.startsWith('target-') || aspect.startsWith('input-')) gens.push(gTargetFields);
    for (const g of gens) for (const [kind, p] of g(base)) yield [kind, withProps(pass, p)];
    const withTargets = (x: Props): Props => ({ ...clone(base), ...x });
    if (aspect.startsWith('target-')) for (const [kind, x] of gTargetKinds()) yield [kind, withProps(pass, withTargets(x))];
    if (aspect.startsWith('input-') || aspect === 'target-input-exclusive' || aspect === 'target-input-json') {
      for (const [kind, x] of gInput()) yield [kind, withProps(pass, withTargets(x))];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    const p = propsOf(template);
    for (const k of Object.keys(p)) { const n = clone(p); delete n[k]; yield [`remove ${k}`, withProps(template, n)]; }
    if (Array.isArray(p.Targets)) {
      for (let i = 0; i < p.Targets.length; i++) {
        if (p.Targets.length > 1) { const n = clone(p); n.Targets.splice(i, 1); yield [`remove Targets[${i}]`, withProps(template, n)]; }
        for (const k of Object.keys(p.Targets[i])) {
          if (k === 'Id' || k === 'Arn') continue;
          const n = clone(p); delete n.Targets[i][k]; yield [`remove Targets[${i}].${k}`, withProps(template, n)];
        }
      }
    }
    if (isObj(p.EventPattern)) {
      for (const k of Object.keys(p.EventPattern)) {
        if (Object.keys(p.EventPattern).length < 2) break;
        const n = clone(p); delete n.EventPattern[k]; yield [`remove EventPattern.${k}`, withProps(template, n)];
      }
    }
    // 他のルール・使われていない前提リソースを外す
    const target = targetRule(template);
    const text = JSON.stringify(template.Resources[target]);
    for (const id of Object.keys(template.Resources)) {
      if (id === target || text.includes(`"${id}"`) || text.includes(`\${${id}`)) continue;
      const t = clone(template);
      delete t.Resources[id];
      for (const r of Object.values(t.Resources) as any[]) if (r.DependsOn === id) delete r.DependsOn;
      yield [`remove resource ${id}`, t];
    }
  },
  focus: (template) => toApiInput(template),
};
