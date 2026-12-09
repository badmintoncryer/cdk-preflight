/**
 * emulator-sweep の SQS キュー ファミリー（AWS::SQS::Queue -> CreateQueue、AWS::SQS::QueuePolicy -> SetQueueAttributes Policy）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのキューをすべて、参照の順（デッドレターキュー -> 元のキュー）に
 * CreateQueue し、QueuePolicy を SetQueueAttributes で載せ、GetQueueAttributes / ListQueueTags で往復を確かめ、最後に全部消す。
 * どれか 1 つでもサービスが拒否すれば rejected（スタックと同じく、どのキューで止まったかは stage に書く）:
 *   - QueueName                                   -> CreateQueue の QueueName（無ければ call が `cdkpf-<論理 ID>-<乱数>` を付け、
 *                                                    FIFO なら `.fifo` を足す。CloudFormation の生成名と同じ形）
 *   - DelaySeconds / MaximumMessageSize / MessageRetentionPeriod / ReceiveMessageWaitTimeSeconds / VisibilityTimeout /
 *     KmsDataKeyReusePeriodSeconds / KmsMasterKeyId / DeduplicationScope / FifoThroughputLimit /
 *     ContentBasedDeduplication / SqsManagedSseEnabled -> 同名の属性（API の属性は全部文字列: 10 -> "10", true -> "true"）
 *   - FifoQueue                                   -> true のときだけ "true"。false は送らない（API は標準キューの
 *                                                    FifoQueue=false を Unknown Attribute FifoQueue で拒否する。本物の AWS で
 *                                                    2026-12-09 に実測。CloudFormation は false を受けて標準キューを作る）
 *   - RedrivePolicy / RedriveAllowPolicy          -> 詰めた JSON 文字列（オブジェクトでも JSON 文字列でも）
 *   - Tags [{Key, Value}]                         -> CreateQueue の tags（マップ）
 *   - QueuePolicy.PolicyDocument                  -> Queues の各キューに SetQueueAttributes Policy（詰めた JSON）
 * 参照: Fn::GetAtt [<Queue>, Arn | QueueName | QueueUrl] / Ref <Queue>（URL）はトークンにして call が作ったキューの値に置き換える。
 * Fn::Sub / Ref の擬似パラメータ（AWS::AccountId / AWS::Region / AWS::Partition）は解決する（アカウントはエミュレータのもの）。
 * Fn::Sub で書いた ARN がテンプレートのキューの QueueName を指すときは、そのキューを先に作る（DependsOn も順序に使う）。
 * それ以外の組み込み関数、未知のプロパティ、SQS 以外のリソースは MapperError（黙って捨てると、送っていない入力を
 * エミュレータが「受理した」ことになる）。QueuePolicy の Queues が空のものも MapperError（API には呼ぶものが無い）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-sqs は emulator-sweep の S3 通知ファミリーと共用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateQueueCommand,
  DeleteQueueCommand,
  GetQueueAttributesCommand,
  ListQueueTagsCommand,
  SetQueueAttributesCommand,
  SQSClient,
} from '@aws-sdk/client-sqs';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- mapper

const QUEUE_TYPE = 'AWS::SQS::Queue';
const POLICY_TYPE = 'AWS::SQS::QueuePolicy';
const REGION = 'us-east-1';

/** エミュレータのアカウント ID に置き換えるトークン。 */
export const ACCOUNT_TOKEN = '${cdkpf:account}';
/** 作ったキューの値に置き換えるトークン。 */
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
export const urlToken = (id: string) => `\${cdkpf:url:${id}}`;
export const nameToken = (id: string) => `\${cdkpf:name:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(arn|url|name):([^}]+)\}/g;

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

/** 値の中の組み込み関数を解決する（擬似パラメータとテンプレートのキューへの参照だけ）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const isQueue = (id: unknown): id is string => typeof id === 'string' && resources[id]?.Type === QUEUE_TYPE;
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    if (isQueue(v.Ref)) return urlToken(v.Ref);
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    if (isQueue(id)) {
      if (attr === 'Arn') return arnToken(id);
      if (attr === 'QueueUrl') return urlToken(id);
      if (attr === 'QueueName') return nameToken(id);
    }
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      if (isQueue(id) && attr === 'Arn') return arnToken(id);
      if (isQueue(id) && attr === 'QueueName') return nameToken(id);
      if (isQueue(id) && attr === undefined) return urlToken(id);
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

/** JSON を持つ属性（RedrivePolicy など）: オブジェクトでも JSON 文字列でも、詰めた JSON 文字列にする。 */
function jsonAttr(v: unknown, resources: Record<string, any>, where: string): string {
  if (typeof v === 'string') {
    try {
      return JSON.stringify(JSON.parse(v));
    } catch {
      return v; // 壊れた JSON もそのまま送る（拒否するのはサービス）
    }
  }
  if (!isObj(v)) throw new MapperError(`${where}: not an object or a JSON string`);
  return JSON.stringify(resolveValue(v, resources, where));
}

const INT_ATTRS = ['DelaySeconds', 'KmsDataKeyReusePeriodSeconds', 'MaximumMessageSize', 'MessageRetentionPeriod', 'ReceiveMessageWaitTimeSeconds', 'VisibilityTimeout'] as const;
const STR_ATTRS = ['DeduplicationScope', 'FifoThroughputLimit', 'KmsMasterKeyId'] as const;
const BOOL_ATTRS = ['ContentBasedDeduplication', 'SqsManagedSseEnabled'] as const;
const QUEUE_FIELDS = [...INT_ATTRS, ...STR_ATTRS, ...BOOL_ATTRS, 'FifoQueue', 'QueueName', 'RedriveAllowPolicy', 'RedrivePolicy', 'Tags'];

export interface MappedQueue {
  /** テンプレートが書いた名前（無ければ call が付ける）。 */
  readonly QueueName?: string;
  readonly fifo: boolean;
  readonly Attributes: Record<string, string>;
  readonly tags?: Record<string, string>;
}

export function mapQueue(props: unknown, resources: Record<string, any> = {}, where = 'Properties'): MappedQueue {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${where}: not an object`);
  only(p, QUEUE_FIELDS, where);
  const a: Record<string, string> = {};
  for (const k of INT_ATTRS) if (p[k] !== undefined) a[k] = intStr(p[k], `${where}.${k}`);
  for (const k of STR_ATTRS) if (p[k] !== undefined) a[k] = literal(p[k], resources, `${where}.${k}`);
  for (const k of BOOL_ATTRS) if (p[k] !== undefined) a[k] = boolStr(p[k], `${where}.${k}`);
  const fifo = p.FifoQueue === undefined ? false : boolStr(p.FifoQueue, `${where}.FifoQueue`) === 'true';
  if (fifo) a.FifoQueue = 'true';
  if (p.RedrivePolicy !== undefined) a.RedrivePolicy = jsonAttr(p.RedrivePolicy, resources, `${where}.RedrivePolicy`);
  if (p.RedriveAllowPolicy !== undefined) a.RedriveAllowPolicy = jsonAttr(p.RedriveAllowPolicy, resources, `${where}.RedriveAllowPolicy`);
  let tags: Record<string, string> | undefined;
  if (p.Tags !== undefined) {
    if (!Array.isArray(p.Tags)) throw new MapperError(`${where}.Tags: not a list`);
    tags = {};
    for (const [i, t] of p.Tags.entries()) {
      const w = `${where}.Tags[${i}]`;
      if (!isObj(t)) throw new MapperError(`${w}: not an object`);
      only(t, ['Key', 'Value'], w);
      const k = literal(t.Key, resources, `${w}.Key`);
      // 同じキーが 2 回: マップに写すと後勝ちで潰れて、送っていない入力になる
      if (k in tags) throw new MapperError(`${w}.Key: duplicate tag key ${JSON.stringify(k)} cannot be expressed as a CreateQueue tags map`);
      tags[k] = literal(t.Value, resources, `${w}.Value`);
    }
  }
  return {
    ...(p.QueueName === undefined ? {} : { QueueName: literal(p.QueueName, resources, `${where}.QueueName`) }),
    fifo,
    Attributes: a,
    ...(tags ? { tags } : {}),
  };
}

export interface MappedPolicy {
  /** キューの URL（トークンかリテラル）。 */
  readonly Queues: string[];
  readonly Policy: string;
}

export function mapPolicy(props: unknown, resources: Record<string, any>, where: string): MappedPolicy {
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  only(props, ['PolicyDocument', 'Queues'], where);
  if (!Array.isArray(props.Queues)) throw new MapperError(`${where}.Queues: not a list`);
  if (!props.Queues.length) throw new MapperError(`${where}.Queues: empty (CloudFormation rejects it; the API has nothing to call)`);
  const queues = props.Queues.map((q: unknown, i: number) => literal(q, resources, `${where}.Queues[${i}]`));
  const doc = props.PolicyDocument;
  let policy: string;
  if (typeof doc === 'string') policy = doc;
  else if (isObj(doc)) policy = JSON.stringify(resolveValue(doc, resources, `${where}.PolicyDocument`));
  else throw new MapperError(`${where}.PolicyDocument: not an object or a JSON string`);
  return { Queues: queues, Policy: policy };
}

// ---------------------------------------------------------------- plan

export interface QueuePlan {
  /** 作る順（参照されるキューが先）。 */
  readonly order: readonly string[];
  readonly queues: Readonly<Record<string, MappedQueue>>;
  /** 論理 ID 順。 */
  readonly policies: Readonly<Record<string, MappedPolicy>>;
}

const tokensIn = (s: string): string[] => [...s.matchAll(TOKEN_RE)].map((m) => m[2]);

export function plan(template: any): QueuePlan {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const queues: Record<string, MappedQueue> = {};
  const policies: Record<string, MappedPolicy> = {};
  const deps: Record<string, Set<string>> = {};
  const ids = Object.keys(resources).sort();
  for (const id of ids) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, ['Type', 'Properties', 'DependsOn'], id);
    if (r.Type === QUEUE_TYPE) queues[id] = mapQueue(r.Properties, resources, `${id}.Properties`);
    else if (r.Type === POLICY_TYPE) policies[id] = mapPolicy(r.Properties, resources, `${id}.Properties`);
    else throw new MapperError(`resource ${id} (${r.Type}) is not an SQS queue or queue policy`);
  }
  if (!Object.keys(queues).length && !Object.keys(policies).length) throw new MapperError('no AWS::SQS::Queue in the template');
  // Fn::Sub で書いた ARN の末尾が、テンプレートのキューの書いた名前
  const byName = new Map(Object.entries(queues).filter(([, q]) => q.QueueName !== undefined).map(([id, q]) => [q.QueueName!, id]));
  for (const [id, q] of Object.entries(queues)) {
    const d = new Set<string>();
    const dependsOn = resources[id].DependsOn;
    for (const x of dependsOn === undefined ? [] : Array.isArray(dependsOn) ? dependsOn : [dependsOn]) if (queues[x]) d.add(x);
    for (const v of Object.values(q.Attributes)) {
      for (const t of tokensIn(v)) d.add(t);
      for (const m of v.matchAll(/arn:aws:sqs:[^:"]*:(?:\$\{cdkpf:account\}|\d{12}):([^"]+)/g)) { const t = byName.get(m[1]); if (t) d.add(t); }
    }
    d.delete(id);
    deps[id] = d;
  }
  const order: string[] = [];
  const visit = (id: string, path: string[]) => {
    if (order.includes(id)) return;
    if (path.includes(id)) throw new MapperError(`queue reference cycle: ${[...path, id].join(' -> ')}`);
    for (const d of [...deps[id]].sort()) visit(d, [...path, id]);
    order.push(id);
  };
  for (const id of Object.keys(queues)) visit(id, []);
  for (const [id, p] of Object.entries(policies)) {
    for (const t of [...p.Queues.flatMap(tokensIn), ...tokensIn(p.Policy)]) {
      if (!queues[t]) throw new MapperError(`${id}: references ${t}, which is not a queue of the template`);
    }
  }
  return { order, queues, policies };
}

export const toApiInput = (template: any): unknown => {
  const p = plan(template);
  return {
    queues: p.order.map((id) => ({ id, ...p.queues[id] })),
    ...(Object.keys(p.policies).length ? { policies: p.policies } : {}),
  };
};

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, SQSClient>();
function sqs(conn: EmulatorConnection): SQSClient {
  let c = clients.get(conn);
  if (!c) {
    // QueueUrl を宛先に使わない（テンプレートの URL や ARN をそのまま送る変異体がある。宛先は常にエミュレータ）
    c = new SQSClient({ ...clientConfig(conn), useQueueUrlAsEndpoint: false });
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

/** 接続ごとのエミュレータのアカウント（使い捨てのキューの ARN から読む）。 */
const accounts = new WeakMap<EmulatorConnection, Promise<string>>();
function accountOf(conn: EmulatorConnection): Promise<string> {
  let a = accounts.get(conn);
  if (!a) {
    a = (async () => {
      const client = sqs(conn);
      const url = (await client.send(new CreateQueueCommand({ QueueName: `cdkpf-acct-${randomBytes(6).toString('hex')}` }))).QueueUrl!;
      const arn = (await client.send(new GetQueueAttributesCommand({ QueueUrl: url, AttributeNames: ['QueueArn'] }))).Attributes?.QueueArn ?? '';
      await client.send(new DeleteQueueCommand({ QueueUrl: url })).catch(() => undefined);
      const account = /^arn:[^:]+:sqs:[^:]*:(\d{12}):/.exec(arn)?.[1];
      if (!account) throw new Error(`emulator-sweep: cannot read the account from ${arn}`);
      return account;
    })();
    accounts.set(conn, a);
  }
  return a;
}

/** CloudFormation の生成名と同じ形（<スタック>-<論理 ID>-<乱数>、80 文字まで、FIFO は .fifo）。 */
export function generatedName(id: string, fifo: boolean): string {
  const suffix = randomBytes(6).toString('hex').toUpperCase();
  const head = `cdkpf-${id}`.slice(0, 80 - (fifo ? 5 : 0) - suffix.length - 1);
  return `${head}-${suffix}${fifo ? '.fifo' : ''}`;
}

interface Made { readonly name: string; readonly url: string; readonly arn: string }

export function substitute(s: string, account: string, made: Record<string, Made>): string {
  return s.split(ACCOUNT_TOKEN).join(account).replace(TOKEN_RE, (m: string, kind: string, id: string) => {
    const q = made[id];
    if (!q) return m;
    return kind === 'arn' ? q.arn : kind === 'url' ? q.url : q.name;
  });
}

/** 往復の比較用に、JSON の属性はパースして maxReceiveCount を数にそろえる（API は "5" でも 5 で返す）。 */
export function attrView(a: Record<string, string | undefined>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(a)) {
    if (v === undefined) continue;
    if (['RedrivePolicy', 'RedriveAllowPolicy', 'Policy'].includes(k)) {
      try {
        const j = JSON.parse(v);
        if (isObj(j) && typeof j.maxReceiveCount === 'string' && /^\d+$/.test(j.maxReceiveCount)) j.maxReceiveCount = Number(j.maxReceiveCount);
        out[k] = j;
        continue;
      } catch { /* そのまま比べる */ }
    }
    out[k] = v;
  }
  return out;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

/** 名前の英数字を乱数の英数字に替える。長さ、英数字以外の文字、最後の . から後ろ（.fifo）はそのまま。 */
export function renameLiteral(name: string): string {
  const dot = name.lastIndexOf('.');
  const head = dot >= 0 ? name.slice(0, dot) : name;
  const bytes = randomBytes(head.length);
  return head.replace(/[A-Za-z0-9]/g, (_c: string, i: number) => ALNUM[bytes[i] % ALNUM.length]) + (dot >= 0 ? name.slice(dot) : '');
}

/** 属性の中の、テンプレートのキューを名前で指す SQS ARN を、送る名前に替える。 */
export function renameArns(s: string, queues: Readonly<Record<string, MappedQueue>>, renamed: Record<string, string>): string {
  let out = s;
  for (const [id, q] of Object.entries(queues)) {
    if (q.QueueName === undefined || !renamed[id]) continue;
    const esc = q.QueueName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    out = out.replace(new RegExp(`(arn:aws:sqs:[^:"]*:[^:"]*:)${esc}(?=["\\\\]|$)`, 'g'), `$1${renamed[id]}`);
  }
  return out;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let p: QueuePlan;
  try {
    p = plan(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = sqs(conn);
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
      if (se.status === 501 || se.code === 'NotImplemented' || se.code === 'UnknownOperationException') {
        return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      }
      if (se.status >= 500) return inconclusive(stage, e);
      return { outcome: 'rejected', stage, errorCode: se.code, errorMessage: se.message };
    }
  };
  const made: Record<string, Made> = {};
  const sent: Record<string, { Attributes: Record<string, string>; tags?: Record<string, string> }> = {};
  try {
    // テンプレートが書いた名前は英数字だけ乱数に替えて送る（長さ・文字種・最後の . から後ろは保つ）。本物の AWS と同じく
    // エミュレータも、消した名前を 60 秒は使わせない（QueueDeletedRecently、1.0.1111 で実測）ので、同じ名前を続けて作れない
    const renamed: Record<string, string> = {};
    const fresh = () => { for (const [id, q] of Object.entries(p.queues)) if (q.QueueName !== undefined) renamed[id] = renameLiteral(q.QueueName); };
    fresh();
    /** エラー文面の乱数の名前を元に戻す（資格判定の差分と最小化が、呼ぶたびに違う文面にならないように）。 */
    const unname = (o: EmulatorOutcome): EmulatorOutcome => {
      let m = o.errorMessage ?? '';
      for (const [id, q] of Object.entries(p.queues)) {
        if (renamed[id] && q.QueueName) m = m.split(renamed[id]).join(q.QueueName);
        if (made[id] && !q.QueueName) m = m.split(made[id].name).join(`<generated:${id}>`);
      }
      return o.errorMessage === undefined ? o : { ...o, errorMessage: m };
    };
    for (const id of p.order) {
      const q = p.queues[id];
      const Attributes: Record<string, string> = {};
      let url = '';
      let name = '';
      let r: EmulatorOutcome | undefined;
      for (let attempt = 0; attempt < 4; attempt++) {
        name = q.QueueName === undefined ? generatedName(id, q.fifo) : renamed[id];
        for (const [k, v] of Object.entries(q.Attributes)) Attributes[k] = renameArns(substitute(v, account, made), p.queues, renamed);
        r = await step(`create_queue ${id}`, async () => {
          url = (await client.send(new CreateQueueCommand({ QueueName: name, Attributes, ...(q.tags ? { tags: q.tags } : {}) }))).QueueUrl ?? '';
        });
        if (r?.errorCode !== 'AWS.SimpleQueueService.QueueDeletedRecently') break;
        // 英数字の少ない名前は乱数でも重なる。名前を替えて、それでも駄目なら 60 秒待つ
        if (attempt === 2) await sleep(61_000); else fresh();
      }
      sent[id] = { Attributes, ...(q.tags ? { tags: q.tags } : {}) };
      if (r) return unname(r);
      made[id] = { name, url, arn: `arn:aws:sqs:${REGION}:${account}:${name}` };
    }
    const policyOf: Record<string, string> = {};
    for (const [pid, pol] of Object.entries(p.policies)) {
      const policy = substitute(pol.Policy, account, made);
      for (const q of pol.Queues) {
        const url = substitute(q, account, made);
        const r = await step(`set_queue_attributes ${pid}`, () => client.send(new SetQueueAttributesCommand({ QueueUrl: url, Attributes: { Policy: policy } })));
        if (r) return unname(r);
        const owner = Object.keys(made).find((id) => made[id].url === url);
        if (owner) policyOf[owner] = policy;
      }
    }
    const expected: Record<string, unknown> = {};
    const actual: Record<string, unknown> = {};
    try {
      for (const id of p.order) {
        const want: Record<string, string> = { ...sent[id].Attributes, ...(policyOf[id] ? { Policy: policyOf[id] } : {}) };
        const got = (await client.send(new GetQueueAttributesCommand({ QueueUrl: made[id].url, AttributeNames: ['All'] }))).Attributes ?? {};
        expected[id] = { Attributes: attrView(want), ...(sent[id].tags ? { tags: sent[id].tags } : {}) };
        actual[id] = { Attributes: attrView(got) };
        if (sent[id].tags) (actual[id] as any).tags = (await client.send(new ListQueueTagsCommand({ QueueUrl: made[id].url }))).Tags ?? {};
      }
    } catch (e) {
      return inconclusive('get_queue_attributes', e);
    }
    return { outcome: 'accepted', roundTripMismatches: subsetMismatches(canonicalJson(expected), canonicalJson(actual)) };
  } finally {
    for (const id of Object.keys(made).reverse()) await client.send(new DeleteQueueCommand({ QueueUrl: made[id].url })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象キュー: 論理 ID `Q`、無ければ他のキューから参照されていない唯一のキュー。 */
export function targetOf(template: any): string {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const qs = Object.keys(resources).filter((k) => resources[k]?.Type === QUEUE_TYPE);
  if (!qs.length) throw new MapperError(`no ${QUEUE_TYPE} in the template`);
  if (qs.includes('Q')) return 'Q';
  const text = (id: string) => JSON.stringify(resources[id]?.Properties ?? {});
  const roots = qs.filter((k) => !qs.some((o) => o !== k && (text(o).includes(`"${k}"`) || text(o).includes(`${k}.`))));
  if (roots.length !== 1) throw new MapperError(`expected one top-level queue, found ${roots.join(', ') || 'none'}`);
  return roots[0];
}

export function propsOf(template: any): Record<string, any> {
  const t = targetOf(template);
  const p = template.Resources[t].Properties ?? {};
  if (!isObj(p)) throw new MapperError(`${t}: Properties is not an object`);
  return p;
}

/** 補助キューの論理 ID（変異体がデッドレターキューを要るときに足す）。 */
export const DLQ = 'CdkpfDlq';
export const DLQ_FIFO = 'CdkpfDlqFifo';

/** 対象キューの Properties を props にしたテンプレート。props が参照する補助キューは足し、参照されなくなった補助キューは消す。 */
export function withProps(template: any, props: Record<string, any>): any {
  const t = clone(template);
  const target = targetOf(template);
  t.Resources[target].Properties = clone(props);
  const helpers = new Set<string>([DLQ, DLQ_FIFO]);
  const text = JSON.stringify(Object.entries(t.Resources).filter(([id]) => !helpers.has(id)));
  for (const [id, fifo] of [[DLQ, false], [DLQ_FIFO, true]] as const) {
    const used = text.includes(`"${id}"`);
    if (used && !t.Resources[id]) t.Resources[id] = { Type: QUEUE_TYPE, Properties: fifo ? { FifoQueue: true } : {} };
    if (!used) delete t.Resources[id];
  }
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Gen = Iterable<readonly [string, P]>;

const set = (base: P, f: (p: P) => void): P => { const p = clone(base); f(p); return p; };
const isFifo = (p: P) => p.FifoQueue === true || p.FifoQueue === 'true';
const dlqRef = (fifo: boolean) => ({ 'Fn::GetAtt': [fifo ? DLQ_FIFO : DLQ, 'Arn'] });
const srcArn = (name: string, region = '${AWS::Region}') => ({ 'Fn::Sub': `arn:\${AWS::Partition}:sqs:${region}:\${AWS::AccountId}:${name}` });

/** 属性ごとの代表値（値域の内側・両端・外側）。 */
export const ATTR_VALUES: Record<string, unknown[]> = {
  DelaySeconds: [0, 900, 901, -1],
  MaximumMessageSize: [1024, 1023, 262144, 262145, 1048576, 1048577],
  MessageRetentionPeriod: [60, 59, 1209600, 1209601],
  ReceiveMessageWaitTimeSeconds: [0, 20, 21],
  VisibilityTimeout: [0, 43200, 43201],
  KmsDataKeyReusePeriodSeconds: [60, 59, 86400, 86401],
  KmsMasterKeyId: ['alias/aws/sqs'],
  SqsManagedSseEnabled: [true, false],
  ContentBasedDeduplication: [true, false],
  DeduplicationScope: ['messageGroup', 'queue', 'message', ''],
  FifoThroughputLimit: ['perQueue', 'perMessageGroupId', 'perGroup', ''],
  FifoQueue: [true, false],
};

function* gOmission(base: P): Gen {
  for (const k of Object.keys(base)) yield ['omission', set(base, (p) => delete p[k])];
}

function* gAttrs(base: P): Gen {
  for (const [k, vs] of Object.entries(ATTR_VALUES)) {
    for (const v of vs) {
      yield [k in base ? `value-${k}` : `added-${k}`, set(base, (p) => { p[k] = v; })];
      // 標準 / FIFO の両方で（FIFO 限定の属性を標準に、の組を突く）
      if (k !== 'FifoQueue') {
        yield [`fifo-${k}`, set(base, (p) => { p[k] = v; p.FifoQueue = true; if (typeof p.QueueName === 'string' && !p.QueueName.endsWith('.fifo')) p.QueueName += '.fifo'; })];
        yield [`standard-${k}`, set(base, (p) => {
          p[k] = v; delete p.FifoQueue;
          if (typeof p.QueueName === 'string' && p.QueueName.endsWith('.fifo')) p.QueueName = p.QueueName.slice(0, -5);
        })];
      }
    }
  }
  // SSE の組
  yield ['sse-pair', set(base, (p) => { p.SqsManagedSseEnabled = true; p.KmsMasterKeyId = 'alias/aws/sqs'; })];
  yield ['sse-pair', set(base, (p) => { p.SqsManagedSseEnabled = false; delete p.KmsMasterKeyId; })];
  yield ['sse-pair', set(base, (p) => { p.KmsDataKeyReusePeriodSeconds = 300; delete p.KmsMasterKeyId; })];
  // 高スループットの組
  for (const ds of ['messageGroup', 'queue']) {
    for (const tl of ['perQueue', 'perMessageGroupId']) {
      yield ['throughput-pair', set(base, (p) => { p.FifoQueue = true; p.DeduplicationScope = ds; p.FifoThroughputLimit = tl; delete p.QueueName; })];
    }
  }
}

function* gName(base: P): Gen {
  const fifo = isFifo(base);
  const names = ['a', 'a'.repeat(80), 'a'.repeat(81), 'a'.repeat(75) + '.fifo', 'a'.repeat(76) + '.fifo', 'a'.repeat(80) + '.fifo',
    'my-queue_1', 'a b', 'a.b', 'q.fifo', 'q.FIFO', '.fifo', '', 'テスト'];
  for (const n of names) yield [`name-${fifo ? 'fifo' : 'standard'}`, set(base, (p) => { p.QueueName = n; })];
  for (const n of ['q.fifo', 'q', 'a'.repeat(80)]) yield ['name-cross', set(base, (p) => { p.QueueName = `cdkpf-${n}`.slice(0, 85); p.FifoQueue = !fifo; })];
}

function* gTags(base: P): Gen {
  const tag = (k: string, v = 'v') => ({ Key: k, Value: v });
  yield ['tags', set(base, (p) => { p.Tags = [tag('k')]; })];
  yield ['tags', set(base, (p) => { p.Tags = []; })];
  yield ['tags', set(base, (p) => { p.Tags = Array.from({ length: 50 }, (_, i) => tag(`k${i}`)); })];
  yield ['tags', set(base, (p) => { p.Tags = Array.from({ length: 51 }, (_, i) => tag(`k${i}`)); })];
  yield ['tags', set(base, (p) => { p.Tags = [tag('k'.repeat(128))]; })];
  yield ['tags', set(base, (p) => { p.Tags = [tag('k'.repeat(129))]; })];
  yield ['tags', set(base, (p) => { p.Tags = [tag('k', 'v'.repeat(256))]; })];
  yield ['tags', set(base, (p) => { p.Tags = [tag('k', 'v'.repeat(257))]; })];
  yield ['tags', set(base, (p) => { p.Tags = [tag('aws:x')]; })];
  yield ['tags', set(base, (p) => { p.Tags = [tag('')]; })];
  yield ['tags', set(base, (p) => { p.Tags = [tag('k', '')]; })];
  yield ['tags', set(base, (p) => { p.Tags = [tag('a*b')]; })];
}

function* gRedrive(base: P): Gen {
  const fifo = isFifo(base);
  const rp = (o: P) => set(base, (p) => { p.RedrivePolicy = o; });
  for (const n of [1, 1000, 0, 1001, -1, '5', 5.5]) yield ['redrive-count', rp({ deadLetterTargetArn: dlqRef(fifo), maxReceiveCount: n })];
  yield ['redrive-missing', rp({ deadLetterTargetArn: dlqRef(fifo) })];
  yield ['redrive-missing', rp({ maxReceiveCount: 5 })];
  yield ['redrive-extra', rp({ deadLetterTargetArn: dlqRef(fifo), maxReceiveCount: 5, extra: 1 })];
  yield ['redrive-type', rp({ deadLetterTargetArn: dlqRef(!fifo), maxReceiveCount: 5 })];
  yield ['redrive-target', rp({ deadLetterTargetArn: srcArn(`cdkpf-missing-dlq${fifo ? '.fifo' : ''}`), maxReceiveCount: 5 })];
  yield ['redrive-target', rp({ deadLetterTargetArn: srcArn(`cdkpf-dlq${fifo ? '.fifo' : ''}`, 'eu-west-1'), maxReceiveCount: 5 })];
  yield ['redrive-target', rp({ deadLetterTargetArn: { 'Fn::Sub': 'arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:topic' }, maxReceiveCount: 5 })];
  yield ['redrive-target', rp({ deadLetterTargetArn: 'not-an-arn', maxReceiveCount: 5 })];
  yield ['redrive-target', rp({ deadLetterTargetArn: '', maxReceiveCount: 5 })];
  yield ['redrive-json', set(base, (p) => { p.RedrivePolicy = '{"maxReceiveCount":5'; })];
  yield ['redrive-json', set(base, (p) => { p.RedrivePolicy = {}; })];
}

function* gRedriveAllow(base: P): Gen {
  const rap = (o: P) => set(base, (p) => { p.RedriveAllowPolicy = o; });
  const srcs = (n: number) => Array.from({ length: n }, (_, i) => srcArn(`cdkpf-src-${i}`));
  for (const perm of ['allowAll', 'denyAll', 'byQueue', 'AllowAll', 'allowSome', '']) yield ['redrive-allow-permission', rap({ redrivePermission: perm })];
  for (const perm of ['allowAll', 'denyAll']) yield ['redrive-allow-with-sources', rap({ redrivePermission: perm, sourceQueueArns: srcs(1) })];
  for (const n of [0, 1, 10, 11]) yield ['redrive-allow-count', rap({ redrivePermission: 'byQueue', sourceQueueArns: srcs(n) })];
  yield ['redrive-allow-source', rap({ redrivePermission: 'byQueue', sourceQueueArns: [srcArn('cdkpf-src', 'eu-west-1')] })];
  yield ['redrive-allow-source', rap({ redrivePermission: 'byQueue', sourceQueueArns: ['not-an-arn'] })];
  yield ['redrive-allow-source', rap({ redrivePermission: 'byQueue', sourceQueueArns: [srcArn('cdkpf-src'), srcArn('cdkpf-src')] })];
  yield ['redrive-allow-source', rap({ redrivePermission: 'byQueue', sourceQueueArns: srcArn('cdkpf-src') })];
  yield ['redrive-allow-missing', rap({})];
  yield ['redrive-allow-missing', rap({ sourceQueueArns: srcs(1) })];
  yield ['redrive-allow-extra', rap({ redrivePermission: 'allowAll', extra: 1 })];
}

/** QueuePolicy を持つテンプレートの変異（Queues の形と文書）。 */
function* policyMutants(pass: any): Iterable<Mutant> {
  const pid = Object.keys(pass.Resources).find((k) => pass.Resources[k]?.Type === POLICY_TYPE);
  if (!pid) return;
  const q = targetOf(pass);
  const withPolicy = (f: (props: P) => void): any => { const t = clone(pass); f(t.Resources[pid].Properties); return t; };
  const stmt = (over: P = {}) => ({ Effect: 'Allow', Principal: { Service: 'sns.amazonaws.com' }, Action: 'sqs:SendMessage', Resource: { 'Fn::GetAtt': [q, 'Arn'] }, ...over });
  const queues: unknown[] = [
    [{ Ref: q }], [{ 'Fn::GetAtt': [q, 'QueueUrl'] }], [{ 'Fn::GetAtt': [q, 'Arn'] }], [{ 'Fn::GetAtt': [q, 'QueueName'] }],
    [{ 'Fn::Sub': `https://sqs.\${AWS::Region}.amazonaws.com/\${AWS::AccountId}/cdkpf-missing` }],
    [{ 'Fn::Sub': `arn:\${AWS::Partition}:sqs:\${AWS::Region}:\${AWS::AccountId}:cdkpf-missing` }],
    [{ Ref: q }, { Ref: q }],
  ];
  for (const v of queues) yield ['policy-queues', withPolicy((p) => { p.Queues = v; })];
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
    { Version: '2012-10-17', Statement: [stmt({ Action: 'sqs:*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 's3:GetObject' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'sqs:NoSuchAction' })] },
    { Version: '2012-10-17', Statement: [stmt({ Resource: '*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Resource: 'arn:aws:s3:::bucket' })] },
    { Version: '2012-10-17', Statement: [stmt({ Sid: 'a b' })] },
    { Version: '2012-10-17', Statement: [stmt({ Sid: 'x' }), stmt({ Sid: 'x' })] },
    { Version: '2012-10-17', Statement: [stmt({ Condition: { ArnEquals: { 'aws:SourceArn': 'arn:aws:sns:us-east-1:123456789012:t' } } })] },
    { Version: '2012-10-17', Statement: [stmt({ Condition: { NoSuchOperator: { 'aws:SourceArn': 'x' } } })] },
    { Version: '2012-10-17', Statement: [(() => { const s: P = stmt(); delete s.Principal; return s; })()] },
    { Version: '2012-10-17', Statement: [(() => { const s: P = stmt(); delete s.Effect; return s; })()] },
    { Version: '2012-10-17', Statement: [stmt({ NotPrincipal: { AWS: '*' } })] },
  ];
  for (const d of docs) yield ['policy-document', withPolicy((p) => { p.PolicyDocument = d; })];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const S = 'pf-sqs-';

export const sqsQueue: ApiFamily = {
  name: 'sqs-queue',
  resourceTypes: [QUEUE_TYPE, POLICY_TYPE],
  selectRules: (ids) => ids.filter((id) => id.startsWith(S)).sort(),
  translationLoss: {},
  notApplicable: {
    [`${S}aws-managed-key-delivery`]: 'the failure shows only when SNS / EventBridge deliver to the queue (a probe custom resource), not in CreateQueue',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const base = propsOf(pass);
    for (const g of [gOmission, gAttrs, gName, gTags, gRedrive, gRedriveAllow]) for (const [kind, p] of g(base)) yield [kind, withProps(pass, p)];
    yield* policyMutants(pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const props = propsOf(template);
    for (const k of Object.keys(props)) yield [`remove ${k}`, withProps(template, set(props, (p) => delete p[k]))];
    for (const k of ['RedrivePolicy', 'RedriveAllowPolicy']) {
      if (isObj(props[k])) for (const f of Object.keys(props[k])) yield [`remove ${k}.${f}`, withProps(template, set(props, (p) => delete p[k][f]))];
    }
    if (Array.isArray(props.Tags) && props.Tags.length > 1) {
      for (let i = 0; i < props.Tags.length; i++) yield [`remove Tags[${i}]`, withProps(template, set(props, (p) => p.Tags.splice(i, 1)))];
    }
    const target = targetOf(template);
    for (const id of Object.keys(template.Resources)) {
      if (id === target) continue;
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
