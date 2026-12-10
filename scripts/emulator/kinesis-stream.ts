/**
 * emulator-sweep の Kinesis Data Streams ファミリー（AWS::Kinesis::Stream / StreamConsumer / ResourcePolicy）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの各リソースを、CloudFormation のハンドラーと同じ API の順で作る:
 *   AWS::Kinesis::Stream（論理 ID 順）
 *     - Name                    -> CreateStream StreamName（無ければ `cdkpf-<論理 ID>-<乱数>`。書いてあれば英数字だけ乱数に替える）
 *     - ShardCount / StreamModeDetails / WarmThroughputMiBps / MaxRecordSizeInKiB / RecordDistributionStrategy
 *                               -> CreateStream の同名の入力（書いていないものは送らない）
 *     - RetentionPeriodHours    -> 24 より大きければ IncreaseStreamRetentionPeriod、小さければ DecreaseStreamRetentionPeriod
 *                                  （CreateStream は 24 時間で作る。24 ちょうどは何も呼ばない）
 *     - DesiredShardLevelMetrics -> EnableEnhancedMonitoring ShardLevelMetrics（空リストは呼ばない）
 *     - StreamEncryption        -> StartStreamEncryption {EncryptionType, KeyId}
 *     - Tags [{Key, Value}]     -> AddTagsToStream（マップ）
 *     各段の前後で ACTIVE を待つ。DescribeStreamSummary / ListTagsForStream で往復を確かめる。
 *   AWS::Kinesis::StreamConsumer（論理 ID 順） -> RegisterStreamConsumer {StreamARN, ConsumerName, Tags}、ACTIVE を待って
 *     DescribeStreamConsumer で往復を確かめる。
 *   AWS::Kinesis::ResourcePolicy（論理 ID 順） -> PutResourcePolicy {ResourceARN, Policy（詰めた JSON）}、GetResourcePolicy で往復。
 * どれか 1 つでもサービスが拒否すれば rejected（stage にどの段で止まったかを書く）。最後にストリームを
 * EnforceConsumerDeletion で消す（コンシューマーとポリシーも一緒に消える）。
 *
 * 参照: Ref <Stream>（名前）/ Fn::GetAtt [<Stream>, Arn] / Ref・Fn::GetAtt [<Consumer>, ConsumerARN] はトークンにして、
 * 作ったものの値に置き換える。Fn::Sub / Ref の擬似パラメータ（AWS::AccountId / AWS::Region / AWS::Partition）は解決する
 * （アカウントはエミュレータのもの）。それ以外の組み込み関数、未知のプロパティ、Kinesis 以外のリソースは MapperError
 * （黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。
 *
 * CloudFormation のハンドラーは一部の組み合わせを API より先に自分の文面で拒否する（AGENTS.md: CreateStream は
 * `ShardCount cannot be set while creating stream in On-Demand StreamMode`、スタックは `ShardCount is not expected when
 * StreamMode=ON_DEMAND`）。この差は文面だけなので、資格判定では silver（コード一致）になる。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-kinesis は emulator-sweep の logs ファミリーと共用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AddTagsToStreamCommand,
  CreateStreamCommand,
  DecreaseStreamRetentionPeriodCommand,
  DeleteStreamCommand,
  DescribeStreamConsumerCommand,
  DescribeStreamSummaryCommand,
  EnableEnhancedMonitoringCommand,
  GetResourcePolicyCommand,
  IncreaseStreamRetentionPeriodCommand,
  KinesisClient,
  ListTagsForResourceCommand,
  ListTagsForStreamCommand,
  PutResourcePolicyCommand,
  RegisterStreamConsumerCommand,
  StartStreamEncryptionCommand,
} from '@aws-sdk/client-kinesis';
// Kinesis の既定は HTTP/2 のハンドラで、エミュレータは ALPN で h2 を返さない（logs ファミリーと同じ。実測: "tlsv1 alert no application protocol"）。
// eslint-disable-next-line import/no-extraneous-dependencies
import { NodeHttpHandler } from '@smithy/node-http-handler';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- mapper

export const STREAM_TYPE = 'AWS::Kinesis::Stream';
export const CONSUMER_TYPE = 'AWS::Kinesis::StreamConsumer';
export const POLICY_TYPE = 'AWS::Kinesis::ResourcePolicy';
const REGION = 'us-east-1';

/** エミュレータのアカウント ID に置き換えるトークン。 */
export const ACCOUNT_TOKEN = '${cdkpf:account}';
/** 作ったものの値に置き換えるトークン。 */
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
export const nameToken = (id: string) => `\${cdkpf:name:${id}}`;
export const consumerToken = (id: string) => `\${cdkpf:carn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(arn|name|carn):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

/** CloudFormation は整数の文字列も整数として送る。小数や非数値は送れない形なので MapperError。 */
function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

const PSEUDO: Record<string, string> = { 'AWS::AccountId': ACCOUNT_TOKEN, 'AWS::Region': REGION, 'AWS::Partition': 'aws' };

/** 値の中の組み込み関数を解決する（擬似パラメータとテンプレートのストリーム・コンシューマーへの参照だけ）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const typeOf = (id: unknown) => (typeof id === 'string' ? resources[id]?.Type : undefined);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    if (typeOf(v.Ref) === STREAM_TYPE) return nameToken(v.Ref);
    if (typeOf(v.Ref) === CONSUMER_TYPE) return consumerToken(v.Ref);
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    if (typeOf(id) === STREAM_TYPE && attr === 'Arn') return arnToken(id);
    if (typeOf(id) === CONSUMER_TYPE && attr === 'ConsumerARN') return consumerToken(id);
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      if (typeOf(id) === STREAM_TYPE && attr === 'Arn') return arnToken(id);
      if (typeOf(id) === STREAM_TYPE && attr === undefined) return nameToken(id);
      if (typeOf(id) === CONSUMER_TYPE && (attr === 'ConsumerARN' || attr === undefined)) return consumerToken(id);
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

function tagMap(tags: unknown, resources: Record<string, any>, where: string): Record<string, string> {
  if (!Array.isArray(tags)) throw new MapperError(`${where}: not a list`);
  const out: Record<string, string> = {};
  for (const [i, t] of tags.entries()) {
    const w = `${where}[${i}]`;
    if (!isObj(t)) throw new MapperError(`${w}: not an object`);
    only(t, ['Key', 'Value'], w);
    const k = literal(t.Key, resources, `${w}.Key`);
    // 同じキーが 2 回: マップに写すと後勝ちで潰れて、送っていない入力になる
    if (k in out) throw new MapperError(`${w}.Key: duplicate tag key ${JSON.stringify(k)} cannot be expressed as a tag map`);
    out[k] = literal(t.Value, resources, `${w}.Value`);
  }
  return out;
}

export interface MappedStream {
  /** テンプレートが書いた名前（無ければ call が付ける）。 */
  readonly StreamName?: string;
  /** CreateStream の StreamName 以外の入力。 */
  readonly create: Record<string, unknown>;
  readonly retention?: number;
  readonly metrics?: string[];
  readonly encryption?: Record<string, unknown>;
  readonly tags?: Record<string, string>;
}

const STREAM_FIELDS = ['DesiredShardLevelMetrics', 'MaxRecordSizeInKiB', 'Name', 'RecordDistributionStrategy', 'RetentionPeriodHours',
  'ShardCount', 'StreamEncryption', 'StreamModeDetails', 'Tags', 'WarmThroughputMiBps'];

export function mapStream(props: unknown, resources: Record<string, any> = {}, where = 'Properties'): MappedStream {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${where}: not an object`);
  only(p, STREAM_FIELDS, where);
  const create: Record<string, unknown> = {};
  for (const k of ['ShardCount', 'WarmThroughputMiBps', 'MaxRecordSizeInKiB']) if (p[k] !== undefined) create[k] = int(p[k], `${where}.${k}`);
  if (p.RecordDistributionStrategy !== undefined) create.RecordDistributionStrategy = literal(p.RecordDistributionStrategy, resources, `${where}.RecordDistributionStrategy`);
  if (p.StreamModeDetails !== undefined) {
    const w = `${where}.StreamModeDetails`;
    if (!isObj(p.StreamModeDetails)) throw new MapperError(`${w}: not an object`);
    only(p.StreamModeDetails, ['StreamMode'], w);
    create.StreamModeDetails = p.StreamModeDetails.StreamMode === undefined ? {} : { StreamMode: literal(p.StreamModeDetails.StreamMode, resources, `${w}.StreamMode`) };
  } else {
    // CloudFormation は書かれていない StreamModeDetails をスキーマの既定値 PROVISIONED として扱う。API の CreateStream は
    // モードも ShardCount も無ければ ON_DEMAND で作るので、そのまま送ると CloudFormation と食い違う（本物の AWS で実測
    // 2026-12-10 us-east-1: Properties が空のストリームは "ShardCount is expected when StreamMode=PROVISIONED" で
    // ROLLBACK_COMPLETE。RecordDistributionStrategy だけのストリームも PROVISIONED として拒否される: 2026-11-26 の omission bench）
    create.StreamModeDetails = { StreamMode: 'PROVISIONED' };
  }
  let metrics: string[] | undefined;
  if (p.DesiredShardLevelMetrics !== undefined) {
    if (!Array.isArray(p.DesiredShardLevelMetrics)) throw new MapperError(`${where}.DesiredShardLevelMetrics: not a list`);
    metrics = p.DesiredShardLevelMetrics.map((m: unknown, i: number) => literal(m, resources, `${where}.DesiredShardLevelMetrics[${i}]`));
  }
  let encryption: Record<string, unknown> | undefined;
  if (p.StreamEncryption !== undefined) {
    const w = `${where}.StreamEncryption`;
    if (!isObj(p.StreamEncryption)) throw new MapperError(`${w}: not an object`);
    only(p.StreamEncryption, ['EncryptionType', 'KeyId'], w);
    encryption = {};
    for (const k of ['EncryptionType', 'KeyId']) if (p.StreamEncryption[k] !== undefined) encryption[k] = literal(p.StreamEncryption[k], resources, `${w}.${k}`);
  }
  return {
    ...(p.Name === undefined ? {} : { StreamName: literal(p.Name, resources, `${where}.Name`) }),
    create,
    ...(p.RetentionPeriodHours === undefined ? {} : { retention: int(p.RetentionPeriodHours, `${where}.RetentionPeriodHours`) }),
    ...(metrics ? { metrics } : {}),
    ...(encryption ? { encryption } : {}),
    ...(p.Tags === undefined ? {} : { tags: tagMap(p.Tags, resources, `${where}.Tags`) }),
  };
}

export interface MappedConsumer {
  readonly StreamARN: string;
  readonly ConsumerName: string;
  readonly Tags?: Record<string, string>;
}

export function mapConsumer(props: unknown, resources: Record<string, any> = {}, where = 'Properties'): MappedConsumer {
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  only(props, ['ConsumerName', 'StreamARN', 'Tags'], where);
  // 必須の欠落もサービスに判断させる（空文字列で送る代わりに、写せない入力として止める）
  if (props.ConsumerName === undefined || props.StreamARN === undefined) throw new MapperError(`${where}: ConsumerName and StreamARN are required`);
  return {
    StreamARN: literal(props.StreamARN, resources, `${where}.StreamARN`),
    ConsumerName: literal(props.ConsumerName, resources, `${where}.ConsumerName`),
    ...(props.Tags === undefined ? {} : { Tags: tagMap(props.Tags, resources, `${where}.Tags`) }),
  };
}

export interface MappedPolicy {
  readonly ResourceARN: string;
  readonly Policy: string;
}

export function mapPolicy(props: unknown, resources: Record<string, any> = {}, where = 'Properties'): MappedPolicy {
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  only(props, ['ResourceArn', 'ResourcePolicy'], where);
  if (props.ResourceArn === undefined || props.ResourcePolicy === undefined) throw new MapperError(`${where}: ResourceArn and ResourcePolicy are required`);
  const doc = props.ResourcePolicy;
  let policy: string;
  if (typeof doc === 'string') policy = doc;
  else if (isObj(doc)) policy = JSON.stringify(resolveValue(doc, resources, `${where}.ResourcePolicy`));
  else throw new MapperError(`${where}.ResourcePolicy: not an object or a JSON string`);
  return { ResourceARN: literal(props.ResourceArn, resources, `${where}.ResourceArn`), Policy: policy };
}

// ---------------------------------------------------------------- plan

export interface KinesisPlan {
  readonly streams: Readonly<Record<string, MappedStream>>;
  readonly consumers: Readonly<Record<string, MappedConsumer>>;
  readonly policies: Readonly<Record<string, MappedPolicy>>;
}

const tokensIn = (s: string): [string, string][] => [...s.matchAll(TOKEN_RE)].map((m) => [m[1], m[2]]);

export function plan(template: any): KinesisPlan {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const streams: Record<string, MappedStream> = {};
  const consumers: Record<string, MappedConsumer> = {};
  const policies: Record<string, MappedPolicy> = {};
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, ['Type', 'Properties', 'DependsOn'], id);
    if (r.Type === STREAM_TYPE) streams[id] = mapStream(r.Properties, resources, `${id}.Properties`);
    else if (r.Type === CONSUMER_TYPE) consumers[id] = mapConsumer(r.Properties, resources, `${id}.Properties`);
    else if (r.Type === POLICY_TYPE) policies[id] = mapPolicy(r.Properties, resources, `${id}.Properties`);
    else throw new MapperError(`resource ${id} (${r.Type}) is not a Kinesis stream, stream consumer or resource policy`);
  }
  if (!Object.keys(streams).length && !Object.keys(consumers).length && !Object.keys(policies).length) {
    throw new MapperError('no Kinesis resource in the template');
  }
  // コンシューマーのトークンはコンシューマーから、ストリームのトークンはストリーム以外からしか使えない（作る順がそうなっている）
  const check = (owner: string, s: string, allowConsumer: boolean) => {
    for (const [kind, t] of tokensIn(s)) {
      if (kind === 'carn' ? !(allowConsumer && consumers[t]) : !streams[t]) throw new MapperError(`${owner}: references ${t}, which cannot be created before it`);
    }
  };
  for (const [id, s] of Object.entries(streams)) check(id, JSON.stringify(s), false);
  for (const [id, c] of Object.entries(consumers)) check(id, JSON.stringify(c), false);
  for (const [id, p] of Object.entries(policies)) check(id, JSON.stringify(p), true);
  return { streams, consumers, policies };
}

export const toApiInput = (template: any): unknown => {
  const p = plan(template);
  return {
    streams: p.streams,
    ...(Object.keys(p.consumers).length ? { consumers: p.consumers } : {}),
    ...(Object.keys(p.policies).length ? { policies: p.policies } : {}),
  };
};

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, KinesisClient>();
function kinesis(conn: EmulatorConnection): KinesisClient {
  let c = clients.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    c = new KinesisClient({ ...cfg, requestHandler: new NodeHttpHandler(cfg.requestHandler) });
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** CloudFormation の生成名と同じ形（<スタック>-<論理 ID>-<乱数>、128 文字まで）。 */
export function generatedName(id: string): string {
  const suffix = randomBytes(6).toString('hex').toUpperCase();
  return `${`cdkpf-${id}`.slice(0, 128 - suffix.length - 1)}-${suffix}`;
}

const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

/** 名前の英数字を乱数の英数字に替える（長さと英数字以外の文字は保つ）。 */
export function renameLiteral(name: string): string {
  const bytes = randomBytes(name.length);
  return name.replace(/[A-Za-z0-9]/g, (_c: string, i: number) => ALNUM[bytes[i] % ALNUM.length]);
}

/** 接続ごとのエミュレータのアカウント（使い捨てのストリームの ARN から読む）。 */
const accounts = new WeakMap<EmulatorConnection, Promise<string>>();
function accountOf(conn: EmulatorConnection): Promise<string> {
  let a = accounts.get(conn);
  if (!a) {
    a = (async () => {
      const client = kinesis(conn);
      const name = `cdkpf-acct-${randomBytes(6).toString('hex')}`;
      await client.send(new CreateStreamCommand({ StreamName: name, ShardCount: 1 }));
      const arn = (await client.send(new DescribeStreamSummaryCommand({ StreamName: name }))).StreamDescriptionSummary?.StreamARN ?? '';
      await client.send(new DeleteStreamCommand({ StreamName: name })).catch(() => undefined);
      const account = /^arn:[^:]+:kinesis:[^:]*:(\d{12}):/.exec(arn)?.[1];
      if (!account) throw new Error(`emulator-sweep: cannot read the account from ${arn}`);
      return account;
    })();
    accounts.set(conn, a);
  }
  return a;
}

interface Made { readonly name: string; readonly arn: string }

export function substitute(s: string, account: string, streams: Record<string, Made>, consumers: Record<string, string>): string {
  return s.split(ACCOUNT_TOKEN).join(account).replace(TOKEN_RE, (m: string, kind: string, id: string) => {
    if (kind === 'carn') return consumers[id] ?? m;
    const st = streams[id];
    if (!st) return m;
    return kind === 'arn' ? st.arn : st.name;
  });
}

/** 文字列中の、テンプレートが書いたストリーム名を指す `stream/<名前>` を、送る名前に替える。 */
export function renameStreamRefs(s: string, renamed: Record<string, [string, string]>): string {
  let out = s;
  for (const [from, to] of Object.values(renamed)) {
    const esc = from.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    out = out.replace(new RegExp(`(:stream/)${esc}(?=["/\\\\]|$)`, 'g'), `$1${to}`);
  }
  return out;
}

export const ALL_METRICS = ['IncomingBytes', 'IncomingRecords', 'IteratorAgeMilliseconds', 'OutgoingBytes', 'OutgoingRecords',
  'ReadProvisionedThroughputExceeded', 'WriteProvisionedThroughputExceeded'];

/** 往復の比較用に、送ったストリームの入力を DescribeStreamSummary の形にする。 */
export function expectedSummary(s: MappedStream): Record<string, unknown> {
  const c = s.create;
  const out: Record<string, unknown> = {};
  if (isObj(c.StreamModeDetails)) out.StreamModeDetails = c.StreamModeDetails;
  if (c.ShardCount !== undefined) out.OpenShardCount = c.ShardCount;
  if (c.MaxRecordSizeInKiB !== undefined) out.MaxRecordSizeInKiB = c.MaxRecordSizeInKiB;
  if (c.RecordDistributionStrategy !== undefined) out.RecordDistributionStrategy = c.RecordDistributionStrategy;
  if (c.WarmThroughputMiBps !== undefined) out.WarmThroughput = { TargetMiBps: c.WarmThroughputMiBps };
  if (s.retention !== undefined) out.RetentionPeriodHours = s.retention;
  if (s.metrics !== undefined && s.metrics.length) {
    out.ShardLevelMetrics = s.metrics.includes('ALL') ? [...ALL_METRICS] : [...new Set(s.metrics)].sort();
  }
  if (s.encryption !== undefined) Object.assign(out, s.encryption);
  return out;
}

/** DescribeStreamSummary の答えを比較の形に（指標はソートした 1 つのリスト）。 */
export function summaryView(d: Record<string, any>): Record<string, unknown> {
  const { EnhancedMonitoring, ...rest } = d;
  const metrics = Array.isArray(EnhancedMonitoring) ? EnhancedMonitoring.flatMap((e: any) => e?.ShardLevelMetrics ?? []) : [];
  return { ...rest, ShardLevelMetrics: [...new Set(metrics)].sort() };
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let p: KinesisPlan;
  try {
    p = plan(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = kinesis(conn);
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
  const waitStream = async (name: string): Promise<void> => {
    for (let i = 0; i < 100; i++) {
      const st = (await client.send(new DescribeStreamSummaryCommand({ StreamName: name }))).StreamDescriptionSummary?.StreamStatus;
      if (st === 'ACTIVE') return;
      await sleep(100);
    }
    throw new Error(`stream ${name} did not become ACTIVE`);
  };
  const waitConsumer = async (arn: string): Promise<void> => {
    for (let i = 0; i < 100; i++) {
      const st = (await client.send(new DescribeStreamConsumerCommand({ ConsumerARN: arn }))).ConsumerDescription?.ConsumerStatus;
      if (st === 'ACTIVE') return;
      await sleep(100);
    }
    throw new Error(`consumer ${arn} did not become ACTIVE`);
  };
  const made: Record<string, Made> = {};
  const madeConsumers: Record<string, string> = {};
  // 論理 ID -> [テンプレートの名前, 送った名前]
  const renamed: Record<string, [string, string]> = {};
  for (const [id, s] of Object.entries(p.streams)) if (s.StreamName !== undefined) renamed[id] = [s.StreamName, renameLiteral(s.StreamName)];
  const sub = (s: string) => renameStreamRefs(substitute(s, account, made, madeConsumers), renamed);
  /** エラー文面の乱数の名前を元に戻す（資格判定の差分と最小化が、呼ぶたびに違う文面にならないように）。 */
  const unname = (o: EmulatorOutcome): EmulatorOutcome => {
    if (o.errorMessage === undefined) return o;
    let m = o.errorMessage;
    for (const [id, st] of Object.entries(made)) m = m.split(st.name).join(renamed[id] ? renamed[id][0] : `<generated:${id}>`);
    for (const [id, [from, to]] of Object.entries(renamed)) if (!made[id]) m = m.split(to).join(from);
    m = m.replace(/(consumer\/[^:\s]+):\d+/g, '$1:<ts>');
    return { ...o, errorMessage: m };
  };
  try {
    const expected: Record<string, unknown> = {};
    for (const [id, s] of Object.entries(p.streams)) {
      const name = renamed[id] ? renamed[id][1] : generatedName(id);
      const create = JSON.parse(sub(JSON.stringify(s.create)));
      let r = await step(`create_stream ${id}`, () => client.send(new CreateStreamCommand({ StreamName: name, ...create })));
      if (r) return unname(r);
      made[id] = { name, arn: `arn:aws:kinesis:${REGION}:${account}:stream/${name}` };
      const wait = async () => step(`wait_stream ${id}`, () => waitStream(name));
      if ((r = await wait())) return unname(r.outcome === 'rejected' ? { ...r, outcome: 'inconclusive' } : r);
      if (s.retention !== undefined && s.retention !== 24) {
        const Cmd = s.retention > 24 ? IncreaseStreamRetentionPeriodCommand : DecreaseStreamRetentionPeriodCommand;
        r = await step(`retention ${id}`, () => client.send(new Cmd({ StreamName: name, RetentionPeriodHours: s.retention! })));
        if (r || (r = await wait())) return unname(r);
      }
      if (s.metrics !== undefined && s.metrics.length) {
        r = await step(`enhanced_monitoring ${id}`, () => client.send(new EnableEnhancedMonitoringCommand({ StreamName: name, ShardLevelMetrics: s.metrics as any })));
        if (r || (r = await wait())) return unname(r);
      }
      if (s.encryption !== undefined) {
        const enc = JSON.parse(sub(JSON.stringify(s.encryption)));
        r = await step(`stream_encryption ${id}`, () => client.send(new StartStreamEncryptionCommand({ StreamName: name, ...enc })));
        if (r || (r = await wait())) return unname(r);
      }
      if (s.tags !== undefined && Object.keys(s.tags).length) {
        r = await step(`add_tags ${id}`, () => client.send(new AddTagsToStreamCommand({ StreamName: name, Tags: s.tags })));
        if (r) return unname(r);
      }
      expected[id] = { summary: JSON.parse(sub(JSON.stringify(expectedSummary(s)))), ...(s.tags ? { tags: s.tags } : {}) };
    }
    for (const [id, c] of Object.entries(p.consumers)) {
      let arn = '';
      const r = await step(`register_consumer ${id}`, async () => {
        arn = (await client.send(new RegisterStreamConsumerCommand({
          StreamARN: sub(c.StreamARN), ConsumerName: c.ConsumerName, ...(c.Tags ? { Tags: c.Tags } : {}),
        }))).Consumer?.ConsumerARN ?? '';
      });
      if (r) return unname(r);
      madeConsumers[id] = arn;
      const w = await step(`wait_consumer ${id}`, () => waitConsumer(arn));
      if (w) return unname({ ...w, outcome: 'inconclusive' });
      expected[id] = { ConsumerName: c.ConsumerName, StreamARN: sub(c.StreamARN), ...(c.Tags ? { tags: c.Tags } : {}) };
    }
    for (const [id, pol] of Object.entries(p.policies)) {
      const arn = sub(pol.ResourceARN);
      const policy = sub(pol.Policy);
      const r = await step(`put_resource_policy ${id}`, () => client.send(new PutResourcePolicyCommand({ ResourceARN: arn, Policy: policy })));
      if (r) return unname(r);
      let doc: unknown = policy;
      try { doc = JSON.parse(policy); } catch { /* そのまま比べる */ }
      expected[id] = { policy: doc };
    }
    const actual: Record<string, unknown> = {};
    try {
      for (const id of Object.keys(p.streams)) {
        const d = (await client.send(new DescribeStreamSummaryCommand({ StreamName: made[id].name }))).StreamDescriptionSummary ?? {};
        actual[id] = { summary: summaryView(d) };
        if (p.streams[id].tags) {
          const tags = (await client.send(new ListTagsForStreamCommand({ StreamName: made[id].name }))).Tags ?? [];
          (actual[id] as any).tags = Object.fromEntries(tags.map((t) => [t.Key, t.Value]));
        }
      }
      for (const id of Object.keys(p.consumers)) {
        const d = (await client.send(new DescribeStreamConsumerCommand({ ConsumerARN: madeConsumers[id] }))).ConsumerDescription;
        actual[id] = { ConsumerName: d?.ConsumerName, StreamARN: d?.StreamARN };
        if (p.consumers[id].Tags) {
          const tags = (await client.send(new ListTagsForResourceCommand({ ResourceARN: madeConsumers[id] }))).Tags ?? [];
          (actual[id] as any).tags = Object.fromEntries(tags.map((t) => [t.Key, t.Value]));
        }
      }
      for (const [id, pol] of Object.entries(p.policies)) {
        const got = (await client.send(new GetResourcePolicyCommand({ ResourceARN: sub(pol.ResourceARN) }))).Policy ?? '';
        let doc: unknown = got;
        try { doc = JSON.parse(got); } catch { /* そのまま比べる */ }
        actual[id] = { policy: doc };
      }
    } catch (e) {
      return inconclusive('read_back', e);
    }
    return { outcome: 'accepted', roundTripMismatches: subsetMismatches(canonicalJson(expected), canonicalJson(actual)) };
  } finally {
    for (const st of Object.values(made)) {
      await client.send(new DeleteStreamCommand({ StreamName: st.name, EnforceConsumerDeletion: true })).catch(() => undefined);
    }
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象ストリーム: 論理 ID 順で最初のストリーム。 */
export function streamOf(template: any): string {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const ids = Object.keys(resources).filter((k) => resources[k]?.Type === STREAM_TYPE).sort();
  if (!ids.length) throw new MapperError(`no ${STREAM_TYPE} in the template`);
  return ids[0];
}

const idsOf = (template: any, type: string): string[] =>
  Object.keys(template?.Resources ?? {}).filter((k) => template.Resources[k]?.Type === type).sort();

type P = Record<string, any>;
type Gen = Iterable<readonly [string, P]>;

const set = (base: P, f: (p: P) => void): P => { const p = clone(base); f(p); return p; };

export function withStreamProps(template: any, props: P): any {
  const t = clone(template);
  t.Resources[streamOf(template)].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

const KMS_X = 'arn:aws:kms:us-west-2:123456789012:key/11111111-2222-3333-4444-555555555555';

function* gOmission(base: P): Gen {
  for (const k of Object.keys(base)) yield ['omission', set(base, (p) => delete p[k])];
  if (isObj(base.StreamEncryption)) for (const k of Object.keys(base.StreamEncryption)) yield ['omission', set(base, (p) => delete p.StreamEncryption[k])];
  if (isObj(base.StreamModeDetails)) yield ['omission', set(base, (p) => { p.StreamModeDetails = {}; })];
}

/** モードと容量の組（ShardCount / WarmThroughputMiBps / MaxRecordSizeInKiB / RecordDistributionStrategy）。 */
function* gMode(base: P): Gen {
  const modes: (string | undefined)[] = [undefined, 'ON_DEMAND', 'PROVISIONED', 'on_demand', ''];
  const shards: (number | undefined)[] = [undefined, 1, 0, -1, 2];
  for (const m of modes) {
    for (const s of shards) {
      yield ['mode-shards', set(base, (p) => {
        if (m === undefined) delete p.StreamModeDetails; else p.StreamModeDetails = { StreamMode: m };
        if (s === undefined) delete p.ShardCount; else p.ShardCount = s;
      })];
    }
  }
  const asMode = (p: P, m: string | undefined) => {
    if (m === 'ON_DEMAND') { p.StreamModeDetails = { StreamMode: 'ON_DEMAND' }; delete p.ShardCount; }
    if (m === 'PROVISIONED') { p.StreamModeDetails = { StreamMode: 'PROVISIONED' }; p.ShardCount = 1; }
    if (m === undefined) { delete p.StreamModeDetails; p.ShardCount = 1; }
  };
  for (const m of ['ON_DEMAND', 'PROVISIONED', undefined]) {
    for (const v of [0, 1, 100, 10240, 10241, -1]) yield ['warm-throughput', set(base, (p) => { asMode(p, m); p.WarmThroughputMiBps = v; })];
    for (const v of [1023, 1024, 10240, 10241, 0]) yield ['max-record-size', set(base, (p) => { asMode(p, m); p.MaxRecordSizeInKiB = v; })];
    for (const v of ['AUTO', 'USER_PARTITION_KEY', 'auto', '']) yield ['record-distribution', set(base, (p) => { asMode(p, m); p.RecordDistributionStrategy = v; })];
  }
}

function* gRetention(base: P): Gen {
  for (const v of [1, 23, 24, 25, 168, 8760, 8761, 0]) yield ['retention', set(base, (p) => { p.RetentionPeriodHours = v; })];
}

function* gMetrics(base: P): Gen {
  const sets: string[][] = [[], ['ALL'], ['ALL', 'IncomingBytes'], ['IncomingBytes', 'ALL'], ['IncomingBytes'], [...ALL_METRICS],
    [...ALL_METRICS, 'ALL'], ['IncomingBytes', 'IncomingBytes'], ['incomingbytes'], ['NoSuchMetric'], ['']];
  for (const m of sets) yield ['shard-metrics', set(base, (p) => { p.DesiredShardLevelMetrics = m; })];
}

function* gEncryption(base: P): Gen {
  const encs: P[] = [
    { EncryptionType: 'KMS', KeyId: 'alias/aws/kinesis' },
    { EncryptionType: 'KMS', KeyId: KMS_X },
    { EncryptionType: 'KMS', KeyId: 'arn:aws:kms:us-east-1:123456789012:alias/aws/kinesis' },
    { EncryptionType: 'KMS', KeyId: 'arn:aws:kms:us-west-2:123456789012:alias/aws/kinesis' },
    { EncryptionType: 'KMS', KeyId: 'alias/cdkpf-missing' },
    { EncryptionType: 'KMS', KeyId: '11111111-2222-3333-4444-555555555555' },
    { EncryptionType: 'KMS', KeyId: 'aws/kinesis' },
    { EncryptionType: 'KMS', KeyId: '' },
    { EncryptionType: 'NONE', KeyId: 'alias/aws/kinesis' },
    { EncryptionType: 'kms', KeyId: 'alias/aws/kinesis' },
    { EncryptionType: 'KMS' },
    { KeyId: 'alias/aws/kinesis' },
  ];
  for (const e of encs) yield ['encryption', set(base, (p) => { p.StreamEncryption = e; })];
}

function* gName(base: P): Gen {
  for (const n of ['a', 'a'.repeat(128), 'a'.repeat(129), 'my-stream_1.x', 'a b', 'a/b', 'a:b', '', 'テスト']) {
    yield ['name', set(base, (p) => { p.Name = n; })];
  }
}

function* gTags(base: P): Gen {
  const tag = (k: string, v = 'v') => ({ Key: k, Value: v });
  const lists: unknown[] = [
    [tag('k')], Array.from({ length: 50 }, (_, i) => tag(`k${i}`)), Array.from({ length: 51 }, (_, i) => tag(`k${i}`)),
    [tag('k'.repeat(128))], [tag('k'.repeat(129))], [tag('k', 'v'.repeat(256))], [tag('k', 'v'.repeat(257))],
    [tag('aws:x')], [tag('')], [tag('k', '')], [tag('a*b')], [],
  ];
  for (const l of lists) yield ['tags', set(base, (p) => { p.Tags = l; })];
}

/** コンシューマーを持つテンプレートの変異（名前・数・ストリーム ARN）。 */
function* consumerMutants(pass: any): Iterable<Mutant> {
  const s = streamOf(pass);
  const cs = idsOf(pass, CONSUMER_TYPE);
  if (!cs.length) return;
  const c0 = cs[0];
  const withC = (f: (props: P) => void): any => { const t = clone(pass); f(t.Resources[c0].Properties); return t; };
  for (const n of ['a', 'a'.repeat(128), 'a'.repeat(129), 'a b', 'a/b', 'a:b', '', 'my-consumer_1.x']) {
    yield ['consumer-name', withC((p) => { p.ConsumerName = n; })];
  }
  const arns: unknown[] = [
    { 'Fn::Sub': 'arn:${AWS::Partition}:kinesis:${AWS::Region}:${AWS::AccountId}:stream/cdkpf-missing' },
    { 'Fn::Sub': `arn:\${AWS::Partition}:kinesis:us-west-2:\${AWS::AccountId}:stream/\${${s}}` },
    'arn:aws:kinesis:us-west-2:123456789012:stream/cdkpf-elsewhere',
    'arn:aws:kinesis:us-east-1:123456789012:stream/cdkpf-elsewhere',
    { 'Fn::Sub': `arn:\${AWS::Partition}:kinesis:\${AWS::Region}:\${AWS::AccountId}:stream/\${${s}}` },
    'not-an-arn',
  ];
  for (const a of arns) yield ['consumer-stream', withC((p) => { p.StreamARN = a; })];
  const tag = (k: string, v = 'v') => ({ Key: k, Value: v });
  for (const l of [[tag('k')], [tag('aws:x')], Array.from({ length: 51 }, (_, i) => tag(`k${i}`))]) {
    yield ['consumer-tags', withC((p) => { p.Tags = l; })];
  }
  // 1 本のストリームのコンシューマー数（上限 20）の両側と、同名の組
  for (const n of [2, 5, 6, 20, 21]) {
    const t = clone(pass);
    for (const id of cs) delete t.Resources[id];
    for (let i = 0; i < n; i++) t.Resources[`C${i}`] = { Type: CONSUMER_TYPE, Properties: { ConsumerName: `cdkpf-c${i}`, StreamARN: { 'Fn::GetAtt': [s, 'Arn'] } } };
    yield ['consumer-count', t];
  }
  {
    const t = clone(pass);
    t.Resources[`${c0}Dup`] = clone(t.Resources[c0]);
    yield ['consumer-duplicate', t];
  }
  {
    // 同じ名前でも別のストリームなら別物
    const t = clone(pass);
    t.Resources[`${s}Other`] = { Type: STREAM_TYPE, Properties: { ShardCount: 1 } };
    t.Resources[`${c0}Dup`] = clone(t.Resources[c0]);
    t.Resources[`${c0}Dup`].Properties.StreamARN = { 'Fn::GetAtt': [`${s}Other`, 'Arn'] };
    yield ['consumer-duplicate', t];
  }
}

/** ResourcePolicy を持つテンプレートの変異（対象 ARN と文書）。 */
function* policyMutants(pass: any): Iterable<Mutant> {
  const pid = idsOf(pass, POLICY_TYPE)[0];
  if (!pid) return;
  const s = streamOf(pass);
  const withPolicy = (f: (props: P) => void): any => { const t = clone(pass); f(t.Resources[pid].Properties); return t; };
  const sArn = { 'Fn::GetAtt': [s, 'Arn'] };
  const principal = { AWS: { 'Fn::Sub': 'arn:aws:iam::${AWS::AccountId}:root' } };
  const stmt = (over: P = {}) => ({ Sid: 'cdkpf', Effect: 'Allow', Principal: principal, Action: 'kinesis:GetRecords', Resource: sArn, ...over });
  const without = (k: string, over: P = {}) => { const x: P = stmt(over); delete x[k]; return x; };
  const docs: unknown[] = [
    { Version: '2012-10-17', Statement: [stmt()] },
    { Statement: [stmt()] },
    { Version: '2008-10-17', Statement: [stmt()] },
    { Version: '2012-10-18', Statement: [stmt()] },
    { Version: '2012-10-17', Statement: [] },
    { Version: '2012-10-17', Statement: stmt() },
    { Version: '2012-10-17', Statement: [stmt({ Effect: 'Deny' })] },
    { Version: '2012-10-17', Statement: [stmt({ Effect: 'allow' })] },
    { Version: '2012-10-17', Statement: [without('Effect')] },
    { Version: '2012-10-17', Statement: [without('Sid')] },
    { Version: '2012-10-17', Statement: [stmt({ Sid: 'a b' })] },
    { Version: '2012-10-17', Statement: [stmt({ Sid: 'x' }), stmt({ Sid: 'x', Action: 'kinesis:DescribeStreamSummary' })] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: '*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: { AWS: '*' } })] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: { Service: 'firehose.amazonaws.com' } })] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: { AWS: 'arn:aws:iam::111122223333:root' } })] },
    { Version: '2012-10-17', Statement: [stmt({ Principal: { AWS: '111122223333' } })] },
    { Version: '2012-10-17', Statement: [without('Principal')] },
    { Version: '2012-10-17', Statement: [without('Principal', { NotPrincipal: principal })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'kinesis:*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: '*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'kinesis:Get*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'kinesis:NoSuchAction' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'kinesis:CreateStream' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'kinesis:SubscribeToShard' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: 'kinesis:PutResourcePolicy' })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: ['kinesis:GetRecords', 'sqs:SendMessage'] })] },
    { Version: '2012-10-17', Statement: [stmt({ Action: [] })] },
    { Version: '2012-10-17', Statement: [without('Action')] },
    { Version: '2012-10-17', Statement: [without('Action', { NotAction: 'kinesis:PutRecord' })] },
    { Version: '2012-10-17', Statement: [stmt({ Resource: '*' })] },
    { Version: '2012-10-17', Statement: [stmt({ Resource: [sArn] })] },
    { Version: '2012-10-17', Statement: [stmt({ Resource: [sArn, sArn] })] },
    { Version: '2012-10-17', Statement: [stmt({ Resource: { 'Fn::Sub': `\${${s}.Arn}/*` } })] },
    { Version: '2012-10-17', Statement: [stmt({ Resource: { 'Fn::Sub': `\${${s}.Arn}/consumer/*` } })] },
    { Version: '2012-10-17', Statement: [without('Resource')] },
    { Version: '2012-10-17', Statement: [without('Resource', { NotResource: sArn })] },
    { Version: '2012-10-17', Statement: [stmt({ Condition: { StringEquals: { 'aws:SourceAccount': '111122223333' } } })] },
    { Version: '2012-10-17', Statement: [stmt({ Condition: { NoSuchOperator: { 'aws:SourceAccount': '111122223333' } } })] },
    { Version: '2012-10-17', Statement: [stmt({ Unknown: 1 })] },
    { Version: '2012-10-17', Id: 'cdkpf', Statement: [stmt()] },
    { Version: '2012-10-17', Statement: [stmt(), stmt({ Sid: 'two', Action: 'kinesis:DescribeStreamSummary' })] },
  ];
  for (const d of docs) yield ['policy-document', withPolicy((p) => { p.ResourcePolicy = d; })];
  const arns: unknown[] = [
    { 'Fn::Sub': 'arn:${AWS::Partition}:kinesis:${AWS::Region}:${AWS::AccountId}:stream/cdkpf-missing' },
    'arn:aws:kinesis:us-west-2:123456789012:stream/cdkpf-elsewhere',
    'not-an-arn',
  ];
  for (const a of arns) yield ['policy-resource-arn', withPolicy((p) => { p.ResourceArn = a; })];
  // コンシューマーに付けるポリシー（Resource は同じ ARN / ストリームの ARN）
  for (const res of ['consumer', 'stream']) {
    const t = clone(pass);
    t.Resources.CdkpfConsumer = { Type: CONSUMER_TYPE, Properties: { ConsumerName: 'cdkpf-pc', StreamARN: sArn } };
    const cArn = { 'Fn::GetAtt': ['CdkpfConsumer', 'ConsumerARN'] };
    t.Resources[pid].Properties.ResourceArn = cArn;
    t.Resources[pid].Properties.ResourcePolicy = {
      Version: '2012-10-17',
      Statement: [stmt({ Action: 'kinesis:SubscribeToShard', Resource: res === 'consumer' ? cArn : sArn })],
    };
    yield ['policy-consumer', t];
  }
  {
    // 同じストリームに 2 つ目のポリシー（後勝ちで上書きされる）
    const t = clone(pass);
    t.Resources[`${pid}Two`] = clone(t.Resources[pid]);
    yield ['policy-duplicate', t];
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const K = 'pf-kinesis-';

export const kinesisStream: ApiFamily = {
  name: 'kinesis-stream',
  resourceTypes: [STREAM_TYPE, CONSUMER_TYPE, POLICY_TYPE],
  // Kinesis Channel（AWS::Kinesis::Channel）のルールは別の API（CreateChannel）なので対象外
  selectRules: (ids) => ids.filter((id) => id.startsWith(K) && !id.startsWith(`${K}channel-`)).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const base = clone(pass.Resources[streamOf(pass)].Properties ?? {});
    const gens = [gOmission, gMode, gRetention, gMetrics, gEncryption, gName, gTags];
    for (const g of gens) for (const [kind, p] of g(base)) yield [kind, withStreamProps(pass, p)];
    yield* consumerMutants(pass);
    yield* policyMutants(pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const resources: Record<string, any> = template.Resources ?? {};
    for (const [id, r] of Object.entries(resources)) {
      const props = r?.Properties;
      if (!isObj(props)) continue;
      for (const k of Object.keys(props)) {
        const t = clone(template); delete t.Resources[id].Properties[k]; yield [`remove ${id}.${k}`, t];
      }
      for (const k of ['StreamEncryption', 'StreamModeDetails']) {
        if (isObj(props[k])) for (const f of Object.keys(props[k])) { const t = clone(template); delete t.Resources[id].Properties[k][f]; yield [`remove ${id}.${k}.${f}`, t]; }
      }
      const stmts = props.ResourcePolicy?.Statement;
      if (Array.isArray(stmts)) {
        for (const [i, st] of stmts.entries()) {
          if (stmts.length > 1) { const t = clone(template); t.Resources[id].Properties.ResourcePolicy.Statement.splice(i, 1); yield [`remove ${id} Statement[${i}]`, t]; }
          if (isObj(st)) for (const f of Object.keys(st)) { const t = clone(template); delete t.Resources[id].Properties.ResourcePolicy.Statement[i][f]; yield [`remove ${id} Statement[${i}].${f}`, t]; }
        }
      }
    }
    for (const id of Object.keys(resources)) {
      if (Object.keys(resources).length < 2) break;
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
