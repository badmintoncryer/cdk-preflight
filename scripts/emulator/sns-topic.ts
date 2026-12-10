/**
 * emulator-sweep の SNS ファミリー（AWS::SNS::Topic -> CreateTopic（+ インラインの Subscription を Subscribe）、
 * AWS::SNS::Subscription -> Subscribe、AWS::SNS::TopicPolicy -> SetTopicAttributes Policy。往復は GetTopicAttributes /
 * ListTagsForResource / GetDataProtectionPolicy / GetSubscriptionAttributes）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの AWS::SQS::Queue（購読先とデッドレターキュー）を先に、
 * 参照の順に CreateQueue し（属性の写像は sqs-queue ファミリーの mapQueue をそのまま使う）、続けてトピックを論理 ID 順に
 * CreateTopic、インラインの Subscription と AWS::SNS::Subscription を Subscribe（ReturnSubscriptionArn: true。https の
 * 購読は確認待ちのままでも ARN が返り、GetSubscriptionAttributes で読める）、最後に TopicPolicy を SetTopicAttributes する。
 * どれか 1 つでもサービスが拒否すれば rejected（stage にどこで止まったか）。呼び出しの最後に全部消す。
 *
 * Topic の写像（CreateTopic の Attributes は全部文字列）:
 *   - TopicName                       -> Name（無ければ `cdkpf-<論理 ID>-<乱数>`、FifoTopic なら `.fifo` 付き）
 *   - DisplayName / KmsMasterKeyId / SignatureVersion / TracingConfig / FifoThroughputScope -> 同名の属性
 *   - FifoTopic                       -> true のときだけ "true"（false は送らない。CloudFormation は false で標準トピックを作る）
 *   - ContentBasedDeduplication       -> "true" / "false"
 *   - MaximumMessageSize              -> 整数の文字列
 *   - ArchivePolicy                   -> 詰めた JSON 文字列
 *   - DeliveryStatusLogging [{Protocol, SuccessFeedbackRoleArn, SuccessFeedbackSampleRate, FailureFeedbackRoleArn}]
 *                                     -> <接頭辞><項目>（http/s -> HTTP、sqs -> SQS、lambda -> Lambda、firehose -> Firehose、
 *                                        application -> Application。同じプロトコルが 2 回は MapperError: 属性が後勝ちで潰れる）
 *   - DataProtectionPolicy            -> CreateTopic の DataProtectionPolicy（詰めた JSON）
 *   - Tags [{Key, Value}]             -> CreateTopic の Tags（リストのまま）
 *   - Subscription [{Protocol, Endpoint}] -> トピックを作った後に Subscribe
 * Subscription の写像: TopicArn / Protocol / Endpoint -> 同名、FilterPolicy / RedrivePolicy / DeliveryPolicy / ReplayPolicy
 * -> 詰めた JSON の属性（オブジェクトでも JSON 文字列でも）、FilterPolicyScope / SubscriptionRoleArn -> 同名の属性、
 * RawMessageDelivery -> "true" / "false"、Region -> Subscribe を送るクライアントのリージョン（CloudFormation と同じく、
 * トピックのあるリージョンとして使われる）。
 * 参照: Ref <Topic>（ARN）/ Fn::GetAtt <Topic>.TopicArn | TopicName、Ref <Queue>（URL）/ Fn::GetAtt <Queue>.Arn | QueueUrl |
 * QueueName はトークンにして、作ったものの値に置き換える。擬似パラメータ（AWS::AccountId はエミュレータのアカウント、
 * AWS::Region、AWS::Partition）と Fn::Sub（変数マップなし）も解く。それ以外の組み込み関数、未知のプロパティ、
 * ここに挙げた以外のリソースタイプ（Lambda、IAM、QueuePolicy、プローブのカスタムリソース）は MapperError。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-sns / client-sqs は emulator-sweep の他のファミリーと共用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateTopicCommand,
  DeleteTopicCommand,
  GetDataProtectionPolicyCommand,
  GetSubscriptionAttributesCommand,
  GetTopicAttributesCommand,
  ListTagsForResourceCommand,
  SetTopicAttributesCommand,
  SNSClient,
  SubscribeCommand,
  UnsubscribeCommand,
} from '@aws-sdk/client-sns';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateQueueCommand, DeleteQueueCommand, SQSClient } from '@aws-sdk/client-sqs';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import {
  ACCOUNT_TOKEN, arnToken as queueArnToken, generatedName as queueName, mapQueue, MappedQueue, nameToken as queueNameToken,
  renameLiteral, substitute as substituteQueues, urlToken as queueUrlToken,
} from './sqs-queue';

// ---------------------------------------------------------------- mapper

export const TOPIC = 'AWS::SNS::Topic';
export const SUBSCRIPTION = 'AWS::SNS::Subscription';
export const TOPIC_POLICY = 'AWS::SNS::TopicPolicy';
export const QUEUE = 'AWS::SQS::Queue';
const REGION = 'us-east-1';

export const topicArnToken = (id: string) => `\${cdkpf:topic:${id}}`;
export const topicNameToken = (id: string) => `\${cdkpf:topicname:${id}}`;
const TOPIC_TOKEN_RE = /\$\{cdkpf:(topic|topicname):([^}]+)\}/g;
const QUEUE_TOKEN_RE = /\$\{cdkpf:(arn|url|name):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function intStr(v: unknown, where: string): string {
  if (typeof v === 'number' && Number.isInteger(v)) return String(v);
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return v;
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

function boolStr(v: unknown, where: string): string {
  if (typeof v === 'boolean') return String(v);
  if (v === 'true' || v === 'false') return v;
  throw new MapperError(`${where}: not a boolean literal: ${JSON.stringify(v)}`);
}

const PSEUDO: Record<string, string> = { 'AWS::AccountId': ACCOUNT_TOKEN, 'AWS::Region': REGION, 'AWS::Partition': 'aws' };

/** 値の中の組み込み関数を解決する（擬似パラメータと、テンプレートのトピック・キューへの参照だけ）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const typeOf = (id: unknown) => (typeof id === 'string' ? resources[id]?.Type : undefined);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    if (typeOf(v.Ref) === TOPIC) return topicArnToken(v.Ref);
    if (typeOf(v.Ref) === QUEUE) return queueUrlToken(v.Ref);
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    if (typeOf(id) === TOPIC && attr === 'TopicArn') return topicArnToken(id);
    if (typeOf(id) === TOPIC && attr === 'TopicName') return topicNameToken(id);
    if (typeOf(id) === QUEUE && attr === 'Arn') return queueArnToken(id);
    if (typeOf(id) === QUEUE && attr === 'QueueUrl') return queueUrlToken(id);
    if (typeOf(id) === QUEUE && attr === 'QueueName') return queueNameToken(id);
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      if (typeOf(id) === TOPIC && (attr === undefined || attr === 'TopicArn')) return topicArnToken(id);
      if (typeOf(id) === TOPIC && attr === 'TopicName') return topicNameToken(id);
      if (typeOf(id) === QUEUE && attr === 'Arn') return queueArnToken(id);
      if (typeOf(id) === QUEUE && attr === 'QueueName') return queueNameToken(id);
      if (typeOf(id) === QUEUE && attr === undefined) return queueUrlToken(id);
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`);
  return out;
}

function literal(v: unknown, resources: Record<string, any>, where: string): string {
  const r = resolveValue(v, resources, where);
  if (typeof r === 'string') return r;
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

/** JSON を持つ属性: オブジェクトでも JSON 文字列でも、詰めた JSON 文字列にする（壊れた JSON 文字列はそのまま送る）。 */
function jsonAttr(v: unknown, resources: Record<string, any>, where: string): string {
  if (typeof v === 'string') {
    try {
      return JSON.stringify(JSON.parse(v));
    } catch {
      return v;
    }
  }
  if (!isObj(v) && !Array.isArray(v)) throw new MapperError(`${where}: not an object or a JSON string`);
  return JSON.stringify(resolveValue(v, resources, where));
}

const LOGGING_PREFIX: Record<string, string> = { 'http/s': 'HTTP', 'sqs': 'SQS', 'lambda': 'Lambda', 'firehose': 'Firehose', 'application': 'Application' };
const TOPIC_STR_ATTRS = ['DisplayName', 'FifoThroughputScope', 'KmsMasterKeyId', 'SignatureVersion', 'TracingConfig'] as const;
const TOPIC_FIELDS = [...TOPIC_STR_ATTRS, 'ArchivePolicy', 'ContentBasedDeduplication', 'DataProtectionPolicy', 'DeliveryStatusLogging',
  'FifoTopic', 'MaximumMessageSize', 'Subscription', 'Tags', 'TopicName'];

export interface MappedSubscription {
  readonly TopicArn: string;
  readonly Protocol: string;
  readonly Endpoint?: string;
  readonly Attributes: Record<string, string>;
  /** Subscribe を送るリージョン（Region を書いたときだけ）。 */
  readonly region?: string;
}

export interface MappedTopic {
  /** テンプレートが書いた名前（無ければ call が付ける）。 */
  readonly Name?: string;
  readonly fifo: boolean;
  readonly Attributes: Record<string, string>;
  readonly Tags?: { Key: string; Value: string }[];
  readonly DataProtectionPolicy?: string;
  /** インラインの Subscription（TopicArn はこのトピック）。 */
  readonly subscriptions: Omit<MappedSubscription, 'TopicArn'>[];
}

export function mapTopic(props: unknown, resources: Record<string, any> = {}, where = 'Properties'): MappedTopic {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${where}: not an object`);
  only(p, TOPIC_FIELDS, where);
  const a: Record<string, string> = {};
  for (const k of TOPIC_STR_ATTRS) if (p[k] !== undefined) a[k] = literal(p[k], resources, `${where}.${k}`);
  const fifo = p.FifoTopic === undefined ? false : boolStr(p.FifoTopic, `${where}.FifoTopic`) === 'true';
  if (fifo) a.FifoTopic = 'true';
  if (p.ContentBasedDeduplication !== undefined) a.ContentBasedDeduplication = boolStr(p.ContentBasedDeduplication, `${where}.ContentBasedDeduplication`);
  if (p.MaximumMessageSize !== undefined) a.MaximumMessageSize = intStr(p.MaximumMessageSize, `${where}.MaximumMessageSize`);
  if (p.ArchivePolicy !== undefined) a.ArchivePolicy = jsonAttr(p.ArchivePolicy, resources, `${where}.ArchivePolicy`);
  if (p.DeliveryStatusLogging !== undefined) {
    if (!Array.isArray(p.DeliveryStatusLogging)) throw new MapperError(`${where}.DeliveryStatusLogging: not a list`);
    const seen = new Set<string>();
    for (const [i, l] of p.DeliveryStatusLogging.entries()) {
      const w = `${where}.DeliveryStatusLogging[${i}]`;
      if (!isObj(l)) throw new MapperError(`${w}: not an object`);
      only(l, ['FailureFeedbackRoleArn', 'Protocol', 'SuccessFeedbackRoleArn', 'SuccessFeedbackSampleRate'], w);
      const proto = literal(l.Protocol, resources, `${w}.Protocol`);
      const prefix = LOGGING_PREFIX[proto];
      if (!prefix) throw new MapperError(`${w}.Protocol: ${JSON.stringify(proto)} has no attribute prefix`);
      if (seen.has(prefix)) throw new MapperError(`${w}.Protocol: ${proto} twice cannot be expressed as topic attributes`);
      seen.add(prefix);
      for (const k of ['SuccessFeedbackRoleArn', 'SuccessFeedbackSampleRate', 'FailureFeedbackRoleArn']) {
        if (l[k] !== undefined) a[`${prefix}${k}`] = literal(l[k], resources, `${w}.${k}`);
      }
    }
  }
  let tags: { Key: string; Value: string }[] | undefined;
  if (p.Tags !== undefined) {
    if (!Array.isArray(p.Tags)) throw new MapperError(`${where}.Tags: not a list`);
    tags = p.Tags.map((t: unknown, i: number) => {
      const w = `${where}.Tags[${i}]`;
      if (!isObj(t)) throw new MapperError(`${w}: not an object`);
      only(t, ['Key', 'Value'], w);
      return { Key: literal(t.Key, resources, `${w}.Key`), Value: literal(t.Value, resources, `${w}.Value`) };
    });
  }
  const subscriptions: Omit<MappedSubscription, 'TopicArn'>[] = [];
  if (p.Subscription !== undefined) {
    if (!Array.isArray(p.Subscription)) throw new MapperError(`${where}.Subscription: not a list`);
    for (const [i, s] of p.Subscription.entries()) {
      const w = `${where}.Subscription[${i}]`;
      if (!isObj(s)) throw new MapperError(`${w}: not an object`);
      only(s, ['Endpoint', 'Protocol'], w);
      subscriptions.push({ Protocol: literal(s.Protocol, resources, `${w}.Protocol`), Endpoint: literal(s.Endpoint, resources, `${w}.Endpoint`), Attributes: {} });
    }
  }
  let dpp: string | undefined;
  if (p.DataProtectionPolicy !== undefined) dpp = jsonAttr(p.DataProtectionPolicy, resources, `${where}.DataProtectionPolicy`);
  return {
    ...(p.TopicName === undefined ? {} : { Name: literal(p.TopicName, resources, `${where}.TopicName`) }),
    fifo,
    Attributes: a,
    ...(tags ? { Tags: tags } : {}),
    ...(dpp === undefined ? {} : { DataProtectionPolicy: dpp }),
    subscriptions,
  };
}

const SUB_JSON_ATTRS = ['DeliveryPolicy', 'FilterPolicy', 'RedrivePolicy', 'ReplayPolicy'] as const;
const SUB_STR_ATTRS = ['FilterPolicyScope', 'SubscriptionRoleArn'] as const;

export function mapSubscription(props: unknown, resources: Record<string, any>, where: string): MappedSubscription {
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  only(props, [...SUB_JSON_ATTRS, ...SUB_STR_ATTRS, 'Endpoint', 'Protocol', 'RawMessageDelivery', 'Region', 'TopicArn'], where);
  if (props.TopicArn === undefined || props.Protocol === undefined) throw new MapperError(`${where}: TopicArn and Protocol are required`);
  const a: Record<string, string> = {};
  for (const k of SUB_JSON_ATTRS) if (props[k] !== undefined) a[k] = jsonAttr(props[k], resources, `${where}.${k}`);
  for (const k of SUB_STR_ATTRS) if (props[k] !== undefined) a[k] = literal(props[k], resources, `${where}.${k}`);
  if (props.RawMessageDelivery !== undefined) a.RawMessageDelivery = boolStr(props.RawMessageDelivery, `${where}.RawMessageDelivery`);
  const region = props.Region === undefined ? undefined : literal(props.Region, resources, `${where}.Region`);
  // Region は API の入力ではなく送り先。リージョン名の形でなければ、送る先が決まらない
  if (region !== undefined && !/^[a-z]+(-[a-z]+)*-\d+$/.test(region)) throw new MapperError(`${where}.Region: ${JSON.stringify(region)} is not a Region name to send the request to`);
  return {
    TopicArn: literal(props.TopicArn, resources, `${where}.TopicArn`),
    Protocol: literal(props.Protocol, resources, `${where}.Protocol`),
    ...(props.Endpoint === undefined ? {} : { Endpoint: literal(props.Endpoint, resources, `${where}.Endpoint`) }),
    Attributes: a,
    ...(region === undefined ? {} : { region }),
  };
}

export interface MappedTopicPolicy {
  /** トピックの ARN（トークンかリテラル）。 */
  readonly Topics: string[];
  readonly Policy: string;
}

export function mapTopicPolicy(props: unknown, resources: Record<string, any>, where: string): MappedTopicPolicy {
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  only(props, ['PolicyDocument', 'Topics'], where);
  if (!Array.isArray(props.Topics)) throw new MapperError(`${where}.Topics: not a list`);
  if (!props.Topics.length) throw new MapperError(`${where}.Topics: empty (the API has nothing to call)`);
  const topics = props.Topics.map((t: unknown, i: number) => literal(t, resources, `${where}.Topics[${i}]`));
  const doc = props.PolicyDocument;
  let policy: string;
  if (typeof doc === 'string') policy = doc;
  else if (isObj(doc)) policy = JSON.stringify(resolveValue(doc, resources, `${where}.PolicyDocument`));
  else throw new MapperError(`${where}.PolicyDocument: not an object or a JSON string`);
  return { Topics: topics, Policy: policy };
}

// ---------------------------------------------------------------- plan

export interface SnsPlan {
  /** 作る順（参照されるキューが先）。 */
  readonly queueOrder: readonly string[];
  readonly queues: Readonly<Record<string, MappedQueue>>;
  /** 論理 ID 順。 */
  readonly topics: Readonly<Record<string, MappedTopic>>;
  readonly subscriptions: Readonly<Record<string, MappedSubscription>>;
  readonly policies: Readonly<Record<string, MappedTopicPolicy>>;
}

const queueTokensIn = (s: string): string[] => [...s.matchAll(QUEUE_TOKEN_RE)].map((m) => m[2]);
const topicTokensIn = (s: string): string[] => [...s.matchAll(TOPIC_TOKEN_RE)].map((m) => m[2]);

export function plan(template: any): SnsPlan {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const queues: Record<string, MappedQueue> = {};
  const topics: Record<string, MappedTopic> = {};
  const subscriptions: Record<string, MappedSubscription> = {};
  const policies: Record<string, MappedTopicPolicy> = {};
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, ['Type', 'Properties', 'DependsOn'], id);
    const w = `${id}.Properties`;
    if (r.Type === QUEUE) queues[id] = mapQueue(r.Properties, resources, w);
    else if (r.Type === TOPIC) topics[id] = mapTopic(r.Properties, resources, w);
    else if (r.Type === SUBSCRIPTION) subscriptions[id] = mapSubscription(r.Properties, resources, w);
    else if (r.Type === TOPIC_POLICY) policies[id] = mapTopicPolicy(r.Properties, resources, w);
    else throw new MapperError(`resource ${id} (${r.Type}) is not an SNS topic, subscription, topic policy or SQS queue`);
  }
  if (!Object.keys(topics).length && !Object.keys(subscriptions).length && !Object.keys(policies).length) {
    throw new MapperError('no SNS resource in the template');
  }
  const queueOrder: string[] = [];
  const visit = (id: string, path: string[]) => {
    if (queueOrder.includes(id)) return;
    if (path.includes(id)) throw new MapperError(`queue reference cycle: ${[...path, id].join(' -> ')}`);
    const deps = new Set(Object.values(queues[id].Attributes).flatMap(queueTokensIn));
    const dependsOn = resources[id].DependsOn;
    for (const x of dependsOn === undefined ? [] : Array.isArray(dependsOn) ? dependsOn : [dependsOn]) if (queues[x]) deps.add(x);
    deps.delete(id);
    for (const d of [...deps].sort()) {
      if (!queues[d]) throw new MapperError(`${id}: references ${d}, which is not a queue of the template`);
      visit(d, [...path, id]);
    }
    queueOrder.push(id);
  };
  for (const id of Object.keys(queues)) visit(id, []);
  // キューの属性はトピックを指せない（キューはトピックより先に作る）
  for (const [id, q] of Object.entries(queues)) {
    if (Object.values(q.Attributes).some((v) => topicTokensIn(v).length)) throw new MapperError(`${id}: a queue attribute references a topic`);
  }
  return { queueOrder, queues, topics, subscriptions, policies };
}

export const toApiInput = (template: any): unknown => {
  const p = plan(template);
  return {
    ...(p.queueOrder.length ? { queues: p.queueOrder.map((id) => ({ id, ...p.queues[id] })) } : {}),
    ...(Object.keys(p.topics).length ? { topics: p.topics } : {}),
    ...(Object.keys(p.subscriptions).length ? { subscriptions: p.subscriptions } : {}),
    ...(Object.keys(p.policies).length ? { policies: p.policies } : {}),
  };
};

// ---------------------------------------------------------------- emulator call

interface Clients { sns: SNSClient; sqs: SQSClient; regional: Map<string, SNSClient> }
const clients = new WeakMap<EmulatorConnection, Clients>();
function clientsOf(conn: EmulatorConnection): Clients {
  let c = clients.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { sns: new SNSClient(clientConfig(conn)), sqs: new SQSClient({ ...clientConfig(conn), useQueueUrlAsEndpoint: false }), regional: new Map() };
    localOnly(c.sns, host);
    localOnly(c.sqs, host);
    clients.set(conn, c);
  }
  return c;
}

/** Region を書いた購読のクライアント（宛先は同じエミュレータ、署名のリージョンだけ変える）。 */
function regional(conn: EmulatorConnection, region: string | undefined): SNSClient {
  const c = clientsOf(conn);
  if (region === undefined || region === conn.region) return c.sns;
  let r = c.regional.get(region);
  if (!r) {
    r = new SNSClient({ ...clientConfig(conn), region });
    localOnly(r, new URL(conn.endpoint).hostname);
    c.regional.set(region, r);
  }
  return r;
}

/** 接続ごとのエミュレータのアカウント（使い捨てのトピックの ARN から読む）。 */
const accounts = new WeakMap<EmulatorConnection, Promise<string>>();
function accountOf(conn: EmulatorConnection): Promise<string> {
  let a = accounts.get(conn);
  if (!a) {
    a = (async () => {
      const sns = clientsOf(conn).sns;
      const arn = (await sns.send(new CreateTopicCommand({ Name: `cdkpf-acct-${randomBytes(6).toString('hex')}` }))).TopicArn ?? '';
      await sns.send(new DeleteTopicCommand({ TopicArn: arn })).catch(() => undefined);
      const account = /^arn:[^:]+:sns:[^:]*:(\d{12}):/.exec(arn)?.[1];
      if (!account) throw new Error(`emulator-sweep: cannot read the account from ${arn}`);
      return account;
    })();
    accounts.set(conn, a);
  }
  return a;
}

/** CloudFormation の生成名と同じ形（<スタック>-<論理 ID>-<乱数>、256 文字まで、FIFO は .fifo）。 */
export function generatedTopicName(id: string, fifo: boolean): string {
  const suffix = randomBytes(6).toString('hex').toUpperCase();
  const head = `cdkpf-${id}`.slice(0, 256 - (fifo ? 5 : 0) - suffix.length - 1);
  return `${head}-${suffix}${fifo ? '.fifo' : ''}`;
}

interface MadeTopic { readonly name: string; readonly arn: string }
interface MadeQueue { readonly name: string; readonly url: string; readonly arn: string }

export function substitute(s: string, account: string, queues: Record<string, MadeQueue>, topics: Record<string, MadeTopic>): string {
  return substituteQueues(s, account, queues).replace(TOPIC_TOKEN_RE, (m: string, kind: string, id: string) => {
    const t = topics[id];
    if (!t) return m;
    return kind === 'topic' ? t.arn : t.name;
  });
}

/** 往復の比較用: JSON の属性はパースし、数を持つ方針（ArchivePolicy など）は数字の文字列を数にそろえる。 */
export function attrView(a: Record<string, string | undefined>): Record<string, unknown> {
  const numify = (v: unknown): unknown => {
    if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
    if (Array.isArray(v)) return v.map(numify);
    if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, numify(x)]));
    return v;
  };
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(a)) {
    if (v === undefined) continue;
    if (['ArchivePolicy', 'DeliveryPolicy', 'FilterPolicy', 'Policy', 'RedrivePolicy', 'ReplayPolicy', 'DataProtectionPolicy'].includes(k)) {
      try {
        const j = JSON.parse(v);
        out[k] = k === 'FilterPolicy' || k === 'Policy' ? j : numify(j);
        continue;
      } catch { /* そのまま比べる */ }
    }
    out[k] = v;
  }
  return out;
}

/** トピックを消す。アーカイブポリシーのある FIFO トピックは先にポリシーを外さないと消せない（InvalidState、本物の AWS と同じ）。 */
async function deleteTopic(sns: SNSClient, arn: string): Promise<void> {
  try {
    await sns.send(new DeleteTopicCommand({ TopicArn: arn }));
  } catch (e) {
    if (serviceError(e)?.code !== 'InvalidState') return;
    await sns.send(new SetTopicAttributesCommand({ TopicArn: arn, AttributeName: 'ArchivePolicy', AttributeValue: '{}' })).catch(() => undefined);
    await sns.send(new DeleteTopicCommand({ TopicArn: arn })).catch(() => undefined);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let p: SnsPlan;
  try {
    p = plan(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clientsOf(conn);
  let account: string;
  try {
    account = await accountOf(conn);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'account', errorMessage: String((e as Error).message) };
  }
  const inconclusive = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const step = async (stage: string, f: () => Promise<unknown>): Promise<EmulatorOutcome | undefined> => {
    try {
      await f();
      return undefined;
    } catch (e) {
      const se = serviceError(e);
      if (!se) return inconclusive(stage, e);
      if (se.status === 501 || se.code === 'NotImplemented' || se.code === 'UnknownOperationException' || se.code === 'InvalidAction') {
        return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      }
      if (se.status >= 500) return inconclusive(stage, e);
      return { outcome: 'rejected', stage, errorCode: se.code, errorMessage: se.message };
    }
  };
  const madeQueues: Record<string, MadeQueue> = {};
  const madeTopics: Record<string, MadeTopic> = {};
  const madeSubs: { arn: string; region?: string }[] = [];
  /** エラー文面の乱数の名前を、呼ぶたびに同じ文面になるように戻す。 */
  const unname = (o: EmulatorOutcome): EmulatorOutcome => {
    let m = o.errorMessage ?? '';
    for (const [id, q] of Object.entries(madeQueues)) m = m.split(q.name).join(p.queues[id].QueueName ?? `<generated:${id}>`);
    for (const [id, t] of Object.entries(madeTopics)) if (p.topics[id].Name === undefined) m = m.split(t.name).join(`<generated:${id}>`);
    return o.errorMessage === undefined ? o : { ...o, errorMessage: m };
  };
  const sub = (s: string) => substitute(s, account, madeQueues, madeTopics);
  try {
    // キュー: 書いた名前は英数字だけ乱数に替える（消したキューの名前は 60 秒使えない。sqs-queue ファミリーと同じ）
    for (const id of p.queueOrder) {
      const q = p.queues[id];
      const name = q.QueueName === undefined ? queueName(id, q.fifo) : renameLiteral(q.QueueName);
      const Attributes: Record<string, string> = {};
      for (const [k, v] of Object.entries(q.Attributes)) Attributes[k] = sub(v);
      let url = '';
      const r = await step(`create_queue ${id}`, async () => {
        url = (await c.sqs.send(new CreateQueueCommand({ QueueName: name, Attributes, ...(q.tags ? { tags: q.tags } : {}) }))).QueueUrl ?? '';
      });
      if (r) return unname(r);
      madeQueues[id] = { name, url, arn: `arn:aws:sqs:${REGION}:${account}:${name}` };
    }
    const sentTopics: Record<string, Record<string, string>> = {};
    for (const [id, t] of Object.entries(p.topics)) {
      const name = t.Name ?? generatedTopicName(id, t.fifo);
      const Attributes: Record<string, string> = {};
      for (const [k, v] of Object.entries(t.Attributes)) Attributes[k] = sub(v);
      sentTopics[id] = Attributes;
      let arn = '';
      const r = await step(`create_topic ${id}`, async () => {
        arn = (await c.sns.send(new CreateTopicCommand({
          Name: name,
          Attributes,
          ...(t.Tags ? { Tags: t.Tags } : {}),
          ...(t.DataProtectionPolicy === undefined ? {} : { DataProtectionPolicy: sub(t.DataProtectionPolicy) }),
        }))).TopicArn ?? '';
      });
      if (r) return unname(r);
      madeTopics[id] = { name, arn };
    }
    const subs: { stage: string; s: MappedSubscription }[] = [];
    for (const [id, t] of Object.entries(p.topics)) {
      t.subscriptions.forEach((s, i) => subs.push({ stage: `subscribe ${id}.Subscription[${i}]`, s: { ...s, TopicArn: topicArnToken(id) } }));
    }
    for (const [id, s] of Object.entries(p.subscriptions)) subs.push({ stage: `subscribe ${id}`, s });
    const sentSubs: { arn: string; region?: string; want: Record<string, string> }[] = [];
    for (const { stage, s } of subs) {
      const client = regional(conn, s.region);
      const Attributes: Record<string, string> = {};
      for (const [k, v] of Object.entries(s.Attributes)) Attributes[k] = sub(v);
      const input = {
        TopicArn: sub(s.TopicArn),
        Protocol: s.Protocol,
        ...(s.Endpoint === undefined ? {} : { Endpoint: sub(s.Endpoint) }),
        ...(Object.keys(Attributes).length ? { Attributes } : {}),
        ReturnSubscriptionArn: true,
      };
      let arn = '';
      const r = await step(stage, async () => { arn = (await client.send(new SubscribeCommand(input))).SubscriptionArn ?? ''; });
      if (r) return unname(r);
      madeSubs.push({ arn, region: s.region });
      sentSubs.push({ arn, region: s.region, want: { ...Attributes, Protocol: input.Protocol, ...(input.Endpoint === undefined ? {} : { Endpoint: input.Endpoint }) } });
    }
    const policyOf: Record<string, string> = {};
    for (const [pid, pol] of Object.entries(p.policies)) {
      const policy = sub(pol.Policy);
      for (const t of pol.Topics) {
        const arn = sub(t);
        const r = await step(`set_topic_attributes ${pid}`, () => c.sns.send(new SetTopicAttributesCommand({ TopicArn: arn, AttributeName: 'Policy', AttributeValue: policy })));
        if (r) return unname(r);
        const owner = Object.keys(madeTopics).find((id) => madeTopics[id].arn === arn);
        if (owner) policyOf[owner] = policy;
      }
    }
    const expected: Record<string, unknown> = {};
    const actual: Record<string, unknown> = {};
    try {
      for (const [id, t] of Object.entries(p.topics)) {
        const arn = madeTopics[id].arn;
        const want = { ...sentTopics[id], ...(policyOf[id] ? { Policy: policyOf[id] } : {}) };
        const got = (await c.sns.send(new GetTopicAttributesCommand({ TopicArn: arn }))).Attributes ?? {};
        expected[id] = { Attributes: attrView(want) };
        actual[id] = { Attributes: attrView(got) };
        if (t.Tags?.length) {
          (expected[id] as any).Tags = Object.fromEntries(t.Tags.map((x) => [x.Key, x.Value]));
          const tags = (await c.sns.send(new ListTagsForResourceCommand({ ResourceArn: arn }))).Tags ?? [];
          (actual[id] as any).Tags = Object.fromEntries(tags.map((x) => [x.Key, x.Value]));
        }
        if (t.DataProtectionPolicy !== undefined) {
          (expected[id] as any).DataProtectionPolicy = attrView({ DataProtectionPolicy: sub(t.DataProtectionPolicy) }).DataProtectionPolicy;
          const got2 = (await c.sns.send(new GetDataProtectionPolicyCommand({ ResourceArn: arn }))).DataProtectionPolicy;
          (actual[id] as any).DataProtectionPolicy = attrView({ DataProtectionPolicy: got2 }).DataProtectionPolicy;
        }
      }
      for (const [i, s] of sentSubs.entries()) {
        const got = (await regional(conn, s.region).send(new GetSubscriptionAttributesCommand({ SubscriptionArn: s.arn }))).Attributes ?? {};
        expected[`subscription[${i}]`] = attrView(s.want);
        actual[`subscription[${i}]`] = attrView(got);
      }
    } catch (e) {
      return inconclusive('get_attributes', e);
    }
    return { outcome: 'accepted', roundTripMismatches: subsetMismatches(canonicalJson(expected), canonicalJson(actual)) };
  } finally {
    for (const s of madeSubs.reverse()) await regional(conn, s.region).send(new UnsubscribeCommand({ SubscriptionArn: s.arn })).catch(() => undefined);
    for (const t of Object.values(madeTopics)) await deleteTopic(c.sns, t.arn);
    for (const q of Object.values(madeQueues).reverse()) await c.sqs.send(new DeleteQueueCommand({ QueueUrl: q.url })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

const ofType = (template: any, type: string): string[] => {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  return Object.keys(resources).filter((k) => resources[k]?.Type === type).sort();
};

/** 変異の対象トピック: 論理 ID `T` / `Topic`、無ければ最初のトピック。 */
export function targetTopic(template: any): string | undefined {
  const ts = ofType(template, TOPIC);
  return ts.find((k) => k === 'T') ?? ts.find((k) => k === 'Topic') ?? ts[0];
}

/** 変異の対象購読: 論理 ID `S` / `Sub`、無ければ最初の購読。 */
export function targetSubscription(template: any): string | undefined {
  const ss = ofType(template, SUBSCRIPTION);
  return ss.find((k) => k === 'S') ?? ss.find((k) => k === 'Sub') ?? ss[0];
}

/** 補助キュー（変異体が購読先・デッドレターキューを要るときに足す）。 */
export const HELPERS: Readonly<Record<string, boolean>> = { CdkpfQ: false, CdkpfQFifo: true, CdkpfDlq: false, CdkpfDlqFifo: true };

/** 参照されている補助キューを足し、参照されなくなった補助キューを消す。 */
export function withHelpers(template: any): any {
  const t = clone(template);
  const text = JSON.stringify(Object.entries(t.Resources).filter(([id]) => !(id in HELPERS)));
  for (const [id, fifo] of Object.entries(HELPERS)) {
    const used = text.includes(`"${id}"`);
    if (used && !t.Resources[id]) t.Resources[id] = { Type: QUEUE, Properties: fifo ? { FifoQueue: true } : {} };
    if (!used) delete t.Resources[id];
  }
  return t;
}

const withResourceProps = (template: any, id: string, props: Record<string, any>): any => {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return withHelpers(t);
};

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Gen = Iterable<readonly [string, P]>;

const set = (base: P, f: (p: P) => void): P => { const p = clone(base); f(p); return p; };
const isFifoTopic = (p: P | undefined) => p?.FifoTopic === true || p?.FifoTopic === 'true';
const qArn = (id: string) => ({ 'Fn::GetAtt': [id, 'Arn'] });
const sub = (s: string) => ({ 'Fn::Sub': s });

/** プロトコルごとの代表の購読先。 */
export function endpointFor(protocol: string, fifo: boolean): P {
  switch (protocol) {
    case 'sqs': return { Endpoint: qArn(fifo ? 'CdkpfQFifo' : 'CdkpfQ') };
    case 'http': return { Endpoint: 'http://example.com/hook' };
    case 'https': return { Endpoint: 'https://example.com/hook' };
    case 'email': case 'email-json': return { Endpoint: 'user@example.com' };
    case 'sms': return { Endpoint: '+15555550100' };
    case 'lambda': return { Endpoint: sub('arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:cdkpf-f') };
    case 'firehose': return {
      Endpoint: sub('arn:${AWS::Partition}:firehose:${AWS::Region}:${AWS::AccountId}:deliverystream/cdkpf-stream'),
      SubscriptionRoleArn: sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:role/cdkpf-role'),
    };
    case 'application': return { Endpoint: sub('arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:endpoint/GCM/cdkpf-app/0000') };
    default: return { Endpoint: 'https://example.com/hook' };
  }
}

const PROTOCOLS = ['sqs', 'https', 'http', 'lambda', 'firehose', 'email', 'email-json', 'sms', 'application'];

/** FilterPolicy の値（1 つの鍵の中身）の代表。 */
export const FILTER_VALUES: unknown[] = [
  ['1'], [], [['1']], '1', 1, null, true, [null], [true], [1.5], [1e9], [1e9 + 1], [-1e9], [-1e9 - 1],
  [{ prefix: 'x' }], [{ prefix: '' }], [{ prefix: 1 }], [{ suffix: 'x' }], [{ suffix: '' }],
  [{ 'anything-but': ['a'] }], [{ 'anything-but': 'a' }], [{ 'anything-but': 1 }], [{ 'anything-but': [] }],
  [{ 'anything-but': { prefix: 'x' } }], [{ 'anything-but': { suffix: 'x' } }], [{ 'anything-but': { wildcard: 'x*' } }],
  [{ 'anything-but': { 'equals-ignore-case': 'x' } }], [{ 'anything-but': { 'equals-ignore-case': ['x'] } }], [{ 'anything-but': { numeric: ['>', 1] } }],
  [{ numeric: ['=', 1] }], [{ numeric: ['>', 0, '<', 10] }], [{ numeric: ['>', 10, '<', 0] }], [{ numeric: ['>', 0, '<', 0] }],
  [{ numeric: ['<', 1, '<', 2] }], [{ numeric: ['>', 'x'] }], [{ numeric: ['>'] }], [{ numeric: [] }], [{ numeric: ['!=', 1] }],
  [{ numeric: ['>=', 1e9] }], [{ numeric: ['>=', 1e9 + 1] }], [{ numeric: ['=', 1.12345] }], [{ numeric: ['=', 1.123456] }],
  [{ exists: true }], [{ exists: false }], [{ exists: 'true' }], [{ exists: true }, '1'],
  [{ cidr: '10.0.0.0/24' }], [{ cidr: '10.0.0.0/33' }], [{ cidr: 'x' }], [{ cidr: '::/0' }],
  [{ 'equals-ignore-case': 'A' }], [{ 'equals-ignore-case': 1 }], [{ 'equals-ignore-case': ['A'] }],
  [{ wildcard: 'a*b' }], [{ wildcard: 'a**b' }], [{ wildcard: 'a*b*c*d' }], [{ wildcard: 1 }],
  [{ 'unknown-op': 'x' }], [{ prefix: 'x', suffix: 'y' }], [{}],
];

function* gFilter(base: P): Gen {
  const fp = (scope: string | undefined, policy: unknown) => set(base, (p) => {
    p.FilterPolicy = policy;
    if (scope === undefined) delete p.FilterPolicyScope; else p.FilterPolicyScope = scope;
  });
  for (const scope of [undefined, 'MessageBody']) {
    const s = scope ?? 'attributes';
    for (const v of FILTER_VALUES) yield [`filter-value-${s}`, fp(scope, { a: v })];
    for (const n of [5, 6]) yield [`filter-keys-${s}`, fp(scope, Object.fromEntries(Array.from({ length: n }, (_, i) => [`k${i}`, ['1']])))];
    // 値の組み合わせ（鍵ごとの値の数の積）は 150 まで
    yield [`filter-combinations-${s}`, fp(scope, { a: Array.from({ length: 10 }, (_, i) => `v${i}`), b: Array.from({ length: 15 }, (_, i) => `v${i}`) })];
    yield [`filter-combinations-${s}`, fp(scope, { a: Array.from({ length: 10 }, (_, i) => `v${i}`), b: Array.from({ length: 16 }, (_, i) => `v${i}`) })];
    yield [`filter-combinations-${s}`, fp(scope, { a: Array.from({ length: 150 }, (_, i) => `v${i}`) })];
    yield [`filter-combinations-${s}`, fp(scope, { a: Array.from({ length: 151 }, (_, i) => `v${i}`) })];
    yield [`filter-shape-${s}`, fp(scope, {})];
    yield [`filter-shape-${s}`, fp(scope, { '': ['1'] })];
    yield [`filter-shape-${s}`, fp(scope, { a: { b: ['1'] } })];
    yield [`filter-shape-${s}`, fp(scope, { a: { b: { c: { d: { e: ['1'] } } } } })];
    yield [`filter-shape-${s}`, fp(scope, { a: { b: { c: { d: { e: { f: ['1'] } } } } } })];
    yield [`filter-shape-${s}`, fp(scope, { a: { b: [] } })];
    yield [`filter-shape-${s}`, fp(scope, { $or: [{ a: ['1'] }, { b: ['1'] }] })];
    yield [`filter-shape-${s}`, fp(scope, { $or: [{ a: ['1'] }] })];
    yield [`filter-shape-${s}`, fp(scope, { $or: [] })];
    yield [`filter-shape-${s}`, fp(scope, { a: ['1'], $or: [{ b: ['1'] }, { c: { d: ['1'] } }] })];
    yield [`filter-shape-${s}`, fp(scope, '{"a":["1"]')];
    yield [`filter-shape-${s}`, fp(scope, '[]')];
  }
  for (const scope of ['MessageAttributes', 'MessageBody', 'MessageHeaders', 'messageBody', '']) {
    yield ['filter-scope', fp(scope, { a: ['1'] })];
    yield ['filter-scope-alone', set(base, (p) => { p.FilterPolicyScope = scope; delete p.FilterPolicy; })];
  }
}

function* gSubscription(base: P, fifo: boolean): Gen {
  // プロトコルと購読先、それぞれで RawMessageDelivery / DeliveryPolicy / RedrivePolicy
  const proto = (pr: string, extra: P = {}) => set(base, (p) => {
    delete p.SubscriptionRoleArn;
    Object.assign(p, { Protocol: pr, ...endpointFor(pr, fifo), ...extra });
  });
  for (const pr of PROTOCOLS) {
    yield ['protocol', proto(pr)];
    yield ['raw-delivery', proto(pr, { RawMessageDelivery: true })];
    yield ['raw-delivery', proto(pr, { RawMessageDelivery: false })];
    yield ['delivery-policy-protocol', proto(pr, { DeliveryPolicy: { healthyRetryPolicy: { numRetries: 3 } } })];
    yield ['redrive-protocol', proto(pr, { RedrivePolicy: { deadLetterTargetArn: qArn(fifo ? 'CdkpfDlqFifo' : 'CdkpfDlq') } })];
  }
  yield ['protocol', proto('SQS')];
  yield ['protocol', proto('HTTPS')];
  yield ['protocol', proto('nope', { Endpoint: 'x' })];
  yield ['protocol', proto('application', { Endpoint: 'https://example.com/hook' })];
  // 購読先の形
  const ep = (pr: string, e: unknown) => proto(pr, { Endpoint: e });
  yield ['endpoint', ep('sqs', { Ref: fifo ? 'CdkpfQFifo' : 'CdkpfQ' })];
  yield ['endpoint', ep('sqs', qArn(fifo ? 'CdkpfQ' : 'CdkpfQFifo'))];
  yield ['endpoint', ep('sqs', sub('arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:cdkpf-missing'))];
  yield ['endpoint', ep('sqs', sub('arn:${AWS::Partition}:sqs:eu-west-1:${AWS::AccountId}:cdkpf-missing'))];
  yield ['endpoint', ep('sqs', sub('arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:cdkpf-topic'))];
  yield ['endpoint', ep('sqs', 'not-an-arn')];
  yield ['endpoint', ep('https', 'http://example.com/hook')];
  yield ['endpoint', ep('http', 'https://example.com/hook')];
  yield ['endpoint', ep('https', 'example.com')];
  yield ['endpoint', ep('https', 'https://')];
  yield ['endpoint', ep('lambda', 'cdkpf-f')];
  yield ['endpoint', ep('lambda', sub('arn:${AWS::Partition}:lambda:eu-west-1:${AWS::AccountId}:function:cdkpf-f'))];
  yield ['endpoint', ep('lambda', sub('arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:cdkpf-f:live'))];
  yield ['endpoint', ep('email', 'not-an-email')];
  yield ['endpoint', ep('sms', '12')];
  yield ['endpoint', proto('https', { Endpoint: undefined })];
  yield ['endpoint', proto('firehose', { SubscriptionRoleArn: undefined })];
  yield ['endpoint', proto('firehose', { SubscriptionRoleArn: 'not-an-arn' })];
  yield ['endpoint', proto('sqs', { SubscriptionRoleArn: sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:role/cdkpf-role') })];
  // DeliveryPolicy（http/s）
  const dp = (d: unknown) => proto('https', { DeliveryPolicy: d });
  const hr = (o: P) => dp({ healthyRetryPolicy: { minDelayTarget: 20, maxDelayTarget: 20, numRetries: 3, ...o } });
  for (const v of [0, 1, 3600, 3601]) yield ['delivery-policy-min', hr({ minDelayTarget: v, maxDelayTarget: Math.max(v, 20) })];
  for (const v of [0, 1, 3600, 3601]) yield ['delivery-policy-max', hr({ minDelayTarget: Math.min(v, 1), maxDelayTarget: v })];
  for (const v of [0, 100, 101, -1]) yield ['delivery-policy-retries', hr({ numRetries: v })];
  for (const [n, m, x] of [[1, 1, 1], [1, 1, 0], [-1, 0, 0], [0, -1, 0], [0, 0, -1], [3, 0, 0], [4, 0, 0]]) {
    yield ['delivery-policy-phases', hr({ numNoDelayRetries: n, numMinDelayRetries: m, numMaxDelayRetries: x })];
  }
  for (const f of ['linear', 'arithmetic', 'geometric', 'exponential', 'quadratic', 'Linear', '']) yield ['delivery-policy-backoff', hr({ backoffFunction: f })];
  yield ['delivery-policy-min-max', hr({ minDelayTarget: 21, maxDelayTarget: 20 })];
  yield ['delivery-policy-min-max', hr({ minDelayTarget: 20, maxDelayTarget: 20 })];
  yield ['delivery-policy-min-max', hr({ minDelayTarget: 20, maxDelayTarget: 20, numRetries: 0, numNoDelayRetries: 0 })];
  for (const v of [0, 1, -1, 1.5]) yield ['delivery-policy-throttle', dp({ throttlePolicy: { maxReceivesPerSecond: v } })];
  for (const ct of ['application/json', 'text/plain', 'text/plain; charset=UTF-8', 'text/html', 'application/xml', '']) {
    yield ['delivery-policy-request', dp({ requestPolicy: { headerContentType: ct } })];
  }
  yield ['delivery-policy-shape', dp({})];
  yield ['delivery-policy-shape', dp({ sicklyRetryPolicy: { numRetries: 3 } })];
  yield ['delivery-policy-shape', dp({ healthyRetryPolicy: { numRetries: 3 }, extra: 1 })];
  yield ['delivery-policy-shape', dp({ healthyRetryPolicy: { numRetries: 3, extra: 1 } })];
  yield ['delivery-policy-shape', dp({ healthyRetryPolicy: { numRetries: '3' } })];
  yield ['delivery-policy-shape', dp({ healthyRetryPolicy: {} })];
  yield ['delivery-policy-shape', dp({ guaranteed: true })];
  yield ['delivery-policy-shape', dp('{"healthyRetryPolicy":')];
  // RedrivePolicy
  const rp = (r: unknown) => set(base, (p) => { p.RedrivePolicy = r; });
  yield ['redrive', rp({ deadLetterTargetArn: qArn(fifo ? 'CdkpfDlqFifo' : 'CdkpfDlq') })];
  yield ['redrive', rp({ deadLetterTargetArn: qArn(fifo ? 'CdkpfDlq' : 'CdkpfDlqFifo') })];
  yield ['redrive', rp({ deadLetterTargetArn: { Ref: 'CdkpfDlq' } })];
  yield ['redrive', rp({ deadLetterTargetArn: sub('arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:cdkpf-missing-dlq') })];
  yield ['redrive', rp({ deadLetterTargetArn: sub('arn:${AWS::Partition}:sqs:eu-west-1:${AWS::AccountId}:cdkpf-dlq') })];
  yield ['redrive', rp({ deadLetterTargetArn: sub('arn:${AWS::Partition}:sqs:${AWS::Region}:111111111111:cdkpf-dlq') })];
  yield ['redrive', rp({ deadLetterTargetArn: sub('arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:cdkpf-topic') })];
  yield ['redrive', rp({ deadLetterTargetArn: 'not-an-arn' })];
  yield ['redrive', rp({ deadLetterTargetArn: '' })];
  yield ['redrive', rp({})];
  yield ['redrive', rp({ deadLetterTargetArn: qArn('CdkpfDlq'), maxReceiveCount: 5 })];
  yield ['redrive', rp('{"deadLetterTargetArn":')];
  // Region
  for (const r of ['us-east-1', 'us-west-2', 'nowhere-1', '', { Ref: 'AWS::Region' }]) yield ['region', set(base, (p) => { p.Region = r; })];
  // ReplayPolicy（FIFO トピックのアーカイブから）
  const rep = (r: unknown) => set(base, (p) => { p.ReplayPolicy = r; });
  yield ['replay', rep({ PointType: 'Timestamp', StartingPoint: '2026-01-01T00:00:00.000Z' })];
  yield ['replay', rep({})];
  yield ['replay', rep({ PointType: 'Nope', StartingPoint: '2026-01-01T00:00:00.000Z' })];
}

function* gTopic(base: P): Gen {
  const fifo = isFifoTopic(base);
  const named = (n: string) => set(base, (p) => { p.TopicName = n; });
  for (const n of ['a', 'a'.repeat(256), 'a'.repeat(257), 'my-topic_1', 'a b', 'a.b', 'テスト', '', 'a'.repeat(251) + '.fifo',
    'a'.repeat(252) + '.fifo', 'q.fifo', 'q.FIFO', '.fifo']) {
    yield [`name-${fifo ? 'fifo' : 'standard'}`, named(`${n}`)];
  }
  const toFifo = (p: P) => { p.FifoTopic = true; if (typeof p.TopicName === 'string' && !p.TopicName.endsWith('.fifo')) p.TopicName += '.fifo'; };
  const toStandard = (p: P) => { delete p.FifoTopic; if (typeof p.TopicName === 'string' && p.TopicName.endsWith('.fifo')) p.TopicName = p.TopicName.slice(0, -5); };
  const both = function* (kind: string, f: (p: P) => void): Gen {
    yield [`fifo-${kind}`, set(base, (p) => { f(p); toFifo(p); })];
    yield [`standard-${kind}`, set(base, (p) => { f(p); toStandard(p); })];
  };
  yield ['fifo-flag', set(base, (p) => { p.FifoTopic = !fifo; })];
  yield ['fifo-flag', set(base, (p) => { p.FifoTopic = false; })];
  for (const v of ['', 'a'.repeat(100), 'a'.repeat(101), 'テスト', 'a\nb']) yield* both('DisplayName', (p) => { p.DisplayName = v; });
  for (const v of ['1', '2', '3', '0', 'v2']) yield* both('SignatureVersion', (p) => { p.SignatureVersion = v; });
  for (const v of ['Active', 'PassThrough', 'On', 'active', '']) yield* both('TracingConfig', (p) => { p.TracingConfig = v; });
  for (const v of [true, false]) yield* both('ContentBasedDeduplication', (p) => { p.ContentBasedDeduplication = v; });
  for (const v of [0, 1, 365, 366, '30', -1]) yield* both('ArchivePolicy', (p) => { p.ArchivePolicy = { MessageRetentionPeriod: v }; });
  yield* both('ArchivePolicy', (p) => { p.ArchivePolicy = {}; });
  yield* both('ArchivePolicy', (p) => { p.ArchivePolicy = { MessageRetentionPeriod: 30, extra: 1 }; });
  for (const v of ['Topic', 'MessageGroup', 'Other', '']) yield* both('FifoThroughputScope', (p) => { p.FifoThroughputScope = v; });
  for (const v of [0, 1023, 1024, 262144, 262145, 2097152, 2097153]) yield* both('MaximumMessageSize', (p) => { p.MaximumMessageSize = v; });
  for (const v of ['alias/aws/sns', '', 'not-a-key', 'arn:aws:kms:us-east-1:111111111111:key/00000000-0000-0000-0000-000000000000']) {
    yield* both('KmsMasterKeyId', (p) => { p.KmsMasterKeyId = v; });
  }
  const role = sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:role/cdkpf-role');
  const log = (o: P) => set(base, (p) => { p.DeliveryStatusLogging = [o]; });
  for (const pr of Object.keys(LOGGING_PREFIX)) yield ['logging-protocol', log({ Protocol: pr, SuccessFeedbackRoleArn: role, FailureFeedbackRoleArn: role, SuccessFeedbackSampleRate: '50' })];
  for (const r of ['0', '100', '101', '-1', 'x', '50.5']) yield ['logging-rate', log({ Protocol: 'sqs', SuccessFeedbackRoleArn: role, FailureFeedbackRoleArn: role, SuccessFeedbackSampleRate: r })];
  yield ['logging-shape', log({ Protocol: 'sqs' })];
  yield ['logging-shape', log({ Protocol: 'sqs', SuccessFeedbackSampleRate: '50' })];
  yield ['logging-shape', log({ Protocol: 'sqs', SuccessFeedbackRoleArn: role })];
  yield ['logging-shape', log({ Protocol: 'sqs', FailureFeedbackRoleArn: role })];
  yield ['logging-shape', log({ Protocol: 'sqs', SuccessFeedbackRoleArn: 'not-an-arn', FailureFeedbackRoleArn: role })];
  const dpp = (d: unknown) => set(base, (p) => { p.DataProtectionPolicy = d; });
  const stmt = (o: P = {}) => ({
    Sid: 'deny', DataDirection: 'Inbound', Principal: ['*'],
    DataIdentifier: ['arn:aws:dataprotection::aws:data-identifier/EmailAddress'], Operation: { Deny: {} }, ...o,
  });
  yield ['data-protection', dpp({ Name: 'p', Description: 'd', Version: '2021-06-01', Statement: [stmt()] })];
  yield ['data-protection', dpp({ Name: 'p', Version: '2021-06-01', Statement: [stmt()] })];
  yield ['data-protection', dpp({ Description: 'd', Version: '2021-06-01', Statement: [stmt()] })];
  yield ['data-protection', dpp({ Name: 'p', Description: 'd', Version: '2012-10-17', Statement: [stmt()] })];
  yield ['data-protection', dpp({ Name: 'p', Description: 'd', Version: '2021-06-01', Statement: [] })];
  yield ['data-protection', dpp({ Name: 'p', Description: 'd', Version: '2021-06-01', Statement: [stmt({ DataDirection: 'Sideways' })] })];
  yield ['data-protection', dpp({ Name: 'p', Description: 'd', Version: '2021-06-01', Statement: [stmt({ Operation: {} })] })];
  yield ['data-protection', dpp({ Name: 'p', Description: 'd', Version: '2021-06-01', Statement: [stmt({ DataIdentifier: ['arn:aws:dataprotection::aws:data-identifier/Nope'] })] })];
  yield ['data-protection', dpp({})];
  const tag = (k: string, v = 'v') => ({ Key: k, Value: v });
  const tags = (t: unknown[]) => set(base, (p) => { p.Tags = t; });
  yield ['tags', tags([tag('k')])];
  yield ['tags', tags([])];
  yield ['tags', tags(Array.from({ length: 50 }, (_, i) => tag(`k${i}`)))];
  yield ['tags', tags(Array.from({ length: 51 }, (_, i) => tag(`k${i}`)))];
  yield ['tags', tags([tag('k'.repeat(128))])];
  yield ['tags', tags([tag('k'.repeat(129))])];
  yield ['tags', tags([tag('k', 'v'.repeat(256))])];
  yield ['tags', tags([tag('k', 'v'.repeat(257))])];
  yield ['tags', tags([tag('aws:x')])];
  yield ['tags', tags([tag('')])];
  yield ['tags', tags([tag('k', '')])];
  yield ['tags', tags([tag('a*b')])];
  yield ['tags', tags([tag('k', 'a'), tag('k', 'b')])];
  // インラインの Subscription
  for (const pr of PROTOCOLS) {
    const { Endpoint } = endpointFor(pr, fifo);
    if (pr === 'firehose') continue; // インラインには SubscriptionRoleArn を書けない（ロールなしの firehose は下で 1 つ）
    yield ['inline-subscription', set(base, (p) => { p.Subscription = [{ Protocol: pr, Endpoint }]; })];
  }
  yield ['inline-subscription', set(base, (p) => { p.Subscription = [{ Protocol: 'firehose', Endpoint: endpointFor('firehose', fifo).Endpoint }]; })];
  yield ['inline-subscription', set(base, (p) => { p.Subscription = []; })];
  yield ['inline-subscription', set(base, (p) => { p.Subscription = [{ Protocol: 'sqs', Endpoint: qArn('CdkpfQ') }, { Protocol: 'sqs', Endpoint: qArn('CdkpfQ') }]; })];
  yield ['inline-subscription', set(base, (p) => { p.Subscription = [{ Protocol: 'sqs', Endpoint: qArn(fifo ? 'CdkpfQ' : 'CdkpfQFifo') }]; })];
  yield ['inline-subscription', set(base, (p) => { p.Subscription = [{ Protocol: 'sqs', Endpoint: { Ref: 'CdkpfQ' } }]; })];
  yield ['inline-subscription', set(base, (p) => { p.MaximumMessageSize = 262145; p.Subscription = [{ Protocol: 'sqs', Endpoint: qArn(fifo ? 'CdkpfQFifo' : 'CdkpfQ') }]; })];
  yield ['inline-subscription', set(base, (p) => { p.MaximumMessageSize = 262145; p.Subscription = [{ Protocol: 'email', Endpoint: 'user@example.com' }]; })];
  yield ['inline-subscription', set(base, (p) => { p.MaximumMessageSize = 262145; p.Subscription = [{ Protocol: 'lambda', Endpoint: endpointFor('lambda', fifo).Endpoint }]; })];
}

/** TopicPolicy を持つテンプレートの変異（Topics の形と文書）。 */
function* policyMutants(pass: any): Iterable<Mutant> {
  const pid = ofType(pass, TOPIC_POLICY)[0];
  const t = targetTopic(pass);
  if (!pid || !t) return;
  const withPolicy = (f: (props: P) => void): any => { const x = clone(pass); f(x.Resources[pid].Properties); return withHelpers(x); };
  const stmt = (over: P = {}) => ({ Effect: 'Allow', Principal: { Service: 'events.amazonaws.com' }, Action: 'sns:Publish', Resource: { Ref: t }, ...over });
  const topics: unknown[] = [
    [{ Ref: t }], [{ 'Fn::GetAtt': [t, 'TopicArn'] }], [{ 'Fn::GetAtt': [t, 'TopicName'] }], ['cdkpf-topic-name'],
    [sub('arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:cdkpf-missing')],
    [sub('arn:${AWS::Partition}:sns:eu-west-1:${AWS::AccountId}:cdkpf-missing')],
    [{ Ref: t }, { Ref: t }],
  ];
  for (const v of topics) yield ['policy-topics', withPolicy((p) => { p.Topics = v; })];
  const docs: unknown[] = [
    { Version: '2012-10-17', Statement: [stmt()] },
    { Statement: [stmt()] },
    { Version: '2008-10-17', Statement: [stmt()] },
    { Version: '2012-10-18', Statement: [stmt()] },
    { Version: '2012-10-17', Statement: [] },
    { Version: '2012-10-17', Statement: stmt() },
    { Version: '2012-10-17', Statement: [stmt({ Effect: 'allow' })] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: '*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: { AWS: '*' } })] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: { AWS: 'arn:aws:iam::111111111111:root' } })] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: { AWS: 'not-an-arn' } })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'sns:*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'SNS:Publish' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 's3:GetObject' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'sns:NoSuchAction' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: [] })] },
    { Version: '2012-10-17', Statement: [stmt({ Resource: '*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Resource: 'arn:aws:s3:::bucket' })] },
    { Version: '2012-10-17', Statement: [stmt({ Resource: sub('arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:cdkpf-other') })] },
    { Version: '2012-10-17', Statement: [stmt({ Sid: 'a b' })] },
    { Version: '2012-10-17', Statement: [stmt({ Sid: 'x' }), stmt({ Sid: 'x' })] },
    { Version: '2012-10-17', Statement: [stmt({ Sid: 'x' }), stmt({ Sid: 'y' })] },
    { Version: '2012-10-17', Statement: [stmt(), stmt()] },
    { Version: '2012-10-17', Statement: [stmt({ Sid: '' })] },
    { Version: '2012-10-17', Statement: [stmt({ Condition: { ArnLike: { 'aws:SourceArn': 'arn:aws:events:us-east-1:123456789012:rule/*' } } })] },
    { Version: '2012-10-17', Statement: [stmt({ Condition: { NoSuchOperator: { 'aws:SourceArn': 'x' } } })] },
    { Version: '2012-10-17', Statement: [(() => { const s: P = stmt(); delete s.Principal; return s; })()] },
    { Version: '2012-10-17', Statement: [(() => { const s: P = stmt(); delete s.Effect; return s; })()] },
    { Version: '2012-10-17', Statement: [(() => { const s: P = stmt(); delete s.Resource; return s; })()] },
    { Version: '2012-10-17', Statement: [stmt({ NotPrincipal: { AWS: '*' } })] },
    { Version: '2012-10-17', Id: 'a b', Statement: [stmt()] },
  ];
  for (const d of docs) yield ['policy-document', withPolicy((p) => { p.PolicyDocument = d; })];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const S = 'pf-sns-';

function* allMutants(pass: any): Iterable<Mutant> {
  const t = targetTopic(pass);
  const s = targetSubscription(pass);
  const topicProps = t ? pass.Resources[t].Properties ?? {} : undefined;
  if (s) {
    const props = pass.Resources[s].Properties ?? {};
    // 購読先のトピックが FIFO かどうか（テンプレートのトピックを Ref で指すときだけ分かる）
    const ref = props.TopicArn?.Ref;
    const fifo = typeof ref === 'string' && isFifoTopic(pass.Resources[ref]?.Properties);
    for (const g of [gFilter(props), gSubscription(props, fifo)]) for (const [kind, p] of g) yield [kind, withResourceProps(pass, s, p)];
  }
  if (t) for (const [kind, p] of gTopic(topicProps)) yield [kind, withResourceProps(pass, t, p)];
  yield* policyMutants(pass);
}

export const snsTopic: ApiFamily = {
  name: 'sns-topic',
  resourceTypes: [TOPIC, SUBSCRIPTION, TOPIC_POLICY, QUEUE],
  selectRules: (ids) => ids.filter((id) => id.startsWith(S)).sort(),
  translationLoss: {},
  notApplicable: {
    [`${S}aws-managed-key-delivery`]: 'the failure shows only when CloudWatch / EventBridge publish to the topic (a probe custom resource), not in CreateTopic or Subscribe',
    [`${S}subscription-lambda-permission`]: 'the failure shows only when SNS invokes the function (a probe custom resource), not in Subscribe',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    yield* allMutants(pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of Object.keys(template.Resources ?? {}).sort()) {
      const props = template.Resources[id]?.Properties;
      if (isObj(props)) {
        for (const k of Object.keys(props)) {
          yield [`remove ${id}.${k}`, withResourceProps(template, id, set(props, (p) => delete p[k]))];
          if (k === 'FilterPolicy' && isObj(props[k]) && Object.keys(props[k]).length > 1) {
            for (const f of Object.keys(props[k])) yield [`remove ${id}.FilterPolicy.${f}`, withResourceProps(template, id, set(props, (p) => delete p[k][f]))];
          }
          if (Array.isArray(props[k]) && props[k].length > 1) {
            for (let i = 0; i < props[k].length; i++) yield [`remove ${id}.${k}[${i}]`, withResourceProps(template, id, set(props, (p) => p[k].splice(i, 1)))];
          }
        }
      }
      const t = clone(template);
      delete t.Resources[id];
      for (const r of Object.values<any>(t.Resources)) {
        if (r.DependsOn === id) delete r.DependsOn;
        else if (Array.isArray(r.DependsOn)) r.DependsOn = r.DependsOn.filter((x: string) => x !== id);
      }
      yield [`remove resource ${id}`, t];
    }
  },
  focus: (template) => toApiInput(template),
};
