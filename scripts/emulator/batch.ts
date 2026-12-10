/**
 * emulator-sweep の AWS Batch ファミリー（コンピューティング環境・ジョブキュー・ジョブ定義・スケジューリングポリシー、
 * それに消費リソースとサービス環境）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Batch リソースを依存の順に API で作る:
 *   AWS::Batch::SchedulingPolicy   -> CreateSchedulingPolicy、DescribeSchedulingPolicies で往復、DeleteSchedulingPolicy
 *   AWS::Batch::ConsumableResource -> CreateConsumableResource、DescribeConsumableResource で往復、DeleteConsumableResource
 *   AWS::Batch::ServiceEnvironment -> CreateServiceEnvironment（VALID になるまで待つ）、DescribeServiceEnvironments で往復、
 *                                     DISABLED にしてから DeleteServiceEnvironment
 *   AWS::Batch::ComputeEnvironment -> CreateComputeEnvironment（VALID になるまで待つ。INVALID は CloudFormation の作成失敗と
 *                                     同じなので拒否と数える）、DescribeComputeEnvironments で往復、DISABLED にしてから削除
 *   AWS::Batch::JobQueue           -> CreateJobQueue（同じく VALID まで待つ）、DescribeJobQueues で往復、DISABLED にしてから削除
 *   AWS::Batch::JobDefinition      -> RegisterJobDefinition、DescribeJobDefinitions で往復、DeregisterJobDefinition
 * 名前（ComputeEnvironmentName / JobQueueName / JobDefinitionName / Name / ConsumableResourceName /
 * ServiceEnvironmentName）が無ければ CloudFormation と同じく生成する（`cdkpf-<論理 ID>-<乱数>`）。
 *
 * ほかのリソースは作らずに、形だけ正しい値で代える（スタンドイン）:
 *   AWS::EC2::VPC / Subnet / SecurityGroup / LaunchTemplate と AWS::IAM::Role。エミュレータ 1.0.1111 の
 *   CreateComputeEnvironment はサブネット・セキュリティグループ・起動テンプレート・サービスロール・インスタンスプロファイル・
 *   EKS クラスターが在るかを見ない（2026-12-10 に実測: どれも存在しない ID / ARN で VALID になった）。
 *   テンプレートの外（アカウントの状態）にあるコンピューティング環境・スケジューリングポリシー・サービス環境を
 *   us-east-1 の ARN で名指ししているジョブキューは、その名前で最小のものを先に作る（エミュレータは在るかを見て、
 *   無ければ `Compute Environments must be created and valid before attaching them to a job queue` と断る）。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-batch の Create*Request$ / RegisterJobDefinitionRequest$ スキーマ）を
 * たどって写す。CloudFormation の名前の先頭を小文字にしたものが API の名前で、違うのは RENAMES だけ
 * （CloudFormation のレジストリスキーマと SDK のモデルを機械的に突き合わせて見つけた 1 つ、2026-12-10、client-batch 3.1188.0）。
 * CloudFormation にしか無い項目（更新・削除のふるまいだけを決めるもの: CFN_ONLY）は作成の API 入力に無いので落とす。
 * それ以外でモデルに無い項目と、先頭が小文字の項目は MapperError。
 *
 * 参照: Ref / Fn::GetAtt / Fn::Sub / Fn::Join。Batch リソースへの参照は作ったものの ARN に置き換えるトークンにする
 * （API 入力の重複排除・JSONL にはトークンのまま残る）。AWS::AccountId はエミュレータのアカウント（000000000000）。
 */
import { createHash, randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as batchSdk from '@aws-sdk/client-batch';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  BatchClient, CreateComputeEnvironmentCommand, CreateConsumableResourceCommand, CreateJobQueueCommand, CreateSchedulingPolicyCommand,
  CreateServiceEnvironmentCommand, DeleteComputeEnvironmentCommand, DeleteConsumableResourceCommand, DeleteJobQueueCommand,
  DeleteSchedulingPolicyCommand, DeleteServiceEnvironmentCommand, DeregisterJobDefinitionCommand, DescribeComputeEnvironmentsCommand,
  DescribeConsumableResourceCommand, DescribeJobDefinitionsCommand, DescribeJobQueuesCommand, DescribeSchedulingPoliciesCommand,
  DescribeServiceEnvironmentsCommand, RegisterJobDefinitionCommand, UpdateComputeEnvironmentCommand, UpdateJobQueueCommand,
  UpdateServiceEnvironmentCommand,
} from '@aws-sdk/client-batch';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const CE = 'AWS::Batch::ComputeEnvironment';
export const JQ = 'AWS::Batch::JobQueue';
export const JD = 'AWS::Batch::JobDefinition';
export const SP = 'AWS::Batch::SchedulingPolicy';
export const CR = 'AWS::Batch::ConsumableResource';
export const SE = 'AWS::Batch::ServiceEnvironment';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const LT = 'AWS::EC2::LaunchTemplate';
const ROLE = 'AWS::IAM::Role';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

/** 作る順（参照される側が先）。 */
type Kind = 'sp' | 'cr' | 'se' | 'ce' | 'jq' | 'jd';
const KINDS: readonly Kind[] = ['sp', 'cr', 'se', 'ce', 'jq', 'jd'];
const KIND_OF: Readonly<Record<string, Kind>> = { [SP]: 'sp', [CR]: 'cr', [SE]: 'se', [CE]: 'ce', [JQ]: 'jq', [JD]: 'jd' };
const ARN_KIND: Readonly<Record<Kind, string>> = {
  sp: 'scheduling-policy', cr: 'consumable-resource', se: 'service-environment', ce: 'compute-environment', jq: 'job-queue', jd: 'job-definition',
};
/** 種類ごとの API の名前の項目と、ARN を返す GetAtt の属性。 */
const NAME_FIELD: Readonly<Record<Kind, string>> = {
  sp: 'name', cr: 'consumableResourceName', se: 'serviceEnvironmentName', ce: 'computeEnvironmentName', jq: 'jobQueueName', jd: 'jobDefinitionName',
};
const ARN_ATTR: Readonly<Record<Kind, readonly string[]>> = {
  sp: ['Arn'], cr: ['ConsumableResourceArn'], se: ['ServiceEnvironmentArn'], ce: ['ComputeEnvironmentArn'], jq: ['JobQueueArn'], jd: ['JobDefinitionArn'],
};

export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:arn:([^}]+)\}/g;
/** CloudFormation が生成する名前の代わり（API 入力は決定的に、call で乱数に替える）。 */
export const nameToken = (id: string) => `cdkpf-${id}-NAME`;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** スタンドインの ID（論理 ID から決定的に）。 */
const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);
export function standIn(type: string, id: string, attr?: string): string | undefined {
  switch (type) {
    case VPC: return attr === undefined || attr === 'VpcId' ? `vpc-${hexOf(id, 17)}` : undefined;
    case SUBNET: return attr === undefined || attr === 'SubnetId' ? `subnet-${hexOf(id, 17)}` : undefined;
    case SG: return attr === undefined || attr === 'GroupId' ? `sg-${hexOf(id, 17)}` : undefined;
    case LT:
      if (attr === undefined || attr === 'LaunchTemplateId') return `lt-${hexOf(id, 17)}`;
      return attr === 'LatestVersionNumber' || attr === 'DefaultVersionNumber' ? '1' : undefined;
    case ROLE:
      if (attr === undefined) return `cdkpf-${id}`;
      return attr === 'Arn' ? `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-${id}` : undefined;
    default: return undefined;
  }
}

/** 値の中の組み込み関数を解決する（擬似パラメータ、スタンドイン、Batch リソースの ARN トークン）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const typeOf = (id: unknown) => (typeof id === 'string' ? resources[id]?.Type : undefined);
  const ref = (id: string, attr?: string): string | undefined => {
    const t = typeOf(id);
    if (t === undefined) return undefined;
    const k = KIND_OF[t];
    if (k !== undefined) return attr === undefined || ARN_ATTR[k].includes(attr) ? arnToken(id) : undefined;
    return standIn(t, id, attr);
  };
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? ref(v.Ref) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? ref(id, attr) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      const r = ref(id, attr);
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], resources, `${where}.Fn::Join`);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/**
 * CloudFormation の名前の先頭を小文字にしても API の名前にならない項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。
 * CloudFormation のレジストリスキーマ（aws-batch-*）と SDK のモデルを機械的に突き合わせて見つけたもの
 * （2026-12-10、client-batch 3.1188.0）。
 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  Volume: { S3FilesVolumeConfiguration: 's3filesVolumeConfiguration' },
};

/**
 * CloudFormation にしか無い項目（SDK の構造体名 -> 項目）。どれも更新と削除のふるまいだけを決め、作成の API 入力には
 * 対応する項目が無い（同じ突き合わせで見つけたもの。読み取り専用の属性は除く）。
 */
export const CFN_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateComputeEnvironmentRequest: ['UpdatePolicy', 'ReplaceComputeEnvironment'],
  ComputeResource: ['UpdateToLatestImageVersion'],
  RegisterJobDefinitionRequest: ['ResourceRetentionPolicy'],
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** map のキーは写さない（Tags、Parameters、EKS の Labels / Limits などのキーはユーザーの値）。 */
function mapValues(v: unknown, elem: any, where: string): Record<string, unknown> {
  if (!isObj(v)) throw new MapperError(`${where}: not a map`);
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, elem, `${where}.${k}`)]));
}

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) return mapValues(v, s & ~128, where);
    if (s === 0) {
      if (typeof v === 'string') return v;
      if (typeof v === 'number' || typeof v === 'boolean') return String(v);
      throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
    }
    if (s === 1) {
      if (typeof v === 'number') return v;
      if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
      throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
    }
    if (s === 2) {
      if (typeof v === 'boolean') return v;
      if (v === 'true' || v === 'false') return v === 'true';
      throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
    }
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const renames = RENAMES[s[2]] ?? {};
    const drop = CFN_ONLY[s[2]] ?? [];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (drop.includes(k)) continue;
      const api = renames[k] ?? (/^[A-Z]/.test(k) ? k[0].toLowerCase() + k.slice(1) : undefined);
      const i = api === undefined ? -1 : names.indexOf(api);
      if (i < 0 || (renames[k] === undefined && Object.values(renames).includes(api!))) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      if (api! in out) throw new MapperError(`${where}: ${k} given twice`);
      out[api!] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) return mapValues(v, s[5], where);
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA: Readonly<Record<Kind, any>> = {
  sp: (batchSdk as any)['CreateSchedulingPolicyRequest$'],
  cr: (batchSdk as any)['CreateConsumableResourceRequest$'],
  se: (batchSdk as any)['CreateServiceEnvironmentRequest$'],
  ce: (batchSdk as any)['CreateComputeEnvironmentRequest$'],
  jq: (batchSdk as any)['CreateJobQueueRequest$'],
  jd: (batchSdk as any)['RegisterJobDefinitionRequest$'],
};

// ---------------------------------------------------------------- mapper

export interface ResourceCall { readonly logicalId: string; readonly kind: Kind; readonly input: Record<string, unknown> }

export interface BatchApiInput {
  /** 作る順（種類の順、同じ種類の中は論理 ID 順）。 */
  readonly calls: ResourceCall[];
  /** テンプレートの外にあり、us-east-1 の ARN で名指しされているもの（種類 -> 名前）。先に最小のものを作る。 */
  readonly accountState: { readonly kind: 'ce' | 'sp' | 'se'; readonly name: string }[];
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const input = toShape(resolveValue(p, resources, `${logicalId}.Properties`), SCHEMA[kind], `${logicalId}.Properties`) as Record<string, unknown>;
  // 名前は API では必須（RegisterJobDefinition / CreateComputeEnvironment ほか）。CloudFormation は書かれていなければ生成する
  if (input[NAME_FIELD[kind]] === undefined) input[NAME_FIELD[kind]] = nameToken(logicalId);
  return { logicalId, kind, input };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];
const STAND_IN_TYPES = new Set([VPC, SUBNET, SG, LT, ROLE]);

const ACCOUNT_ARN_RE = new RegExp(`^arn:aws:batch:${REGION}:${EMULATOR_ACCOUNT}:(compute-environment|scheduling-policy|service-environment)/([A-Za-z0-9_-]+)$`);
const KIND_OF_ARN: Readonly<Record<string, 'ce' | 'sp' | 'se'>> = { 'compute-environment': 'ce', 'scheduling-policy': 'sp', 'service-environment': 'se' };

export function toApiInput(template: any): BatchApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const calls: ResourceCall[] = [];
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const type = String(r.Type);
    if (STAND_IN_TYPES.has(type)) continue;
    calls.push(mapResource(type, r.Properties, id, resources));
  }
  if (!calls.length) throw new MapperError('no AWS::Batch resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  // ジョブキューが ARN で名指しするアカウントの状態
  const accountState: { kind: 'ce' | 'sp' | 'se'; name: string }[] = [];
  const named = new Set(calls.map((c) => `${c.kind}/${c.input[NAME_FIELD[c.kind]]}`));
  const note = (v: unknown) => {
    const m = typeof v === 'string' ? ACCOUNT_ARN_RE.exec(v) : null;
    if (!m) return;
    const kind = KIND_OF_ARN[m[1]];
    const key = `${kind}/${m[2]}`;
    if (named.has(key)) return;
    named.add(key);
    accountState.push({ kind, name: m[2] });
  };
  for (const c of calls.filter((x) => x.kind === 'jq')) {
    note(c.input.schedulingPolicyArn);
    for (const o of (c.input.computeEnvironmentOrder as any[] | undefined) ?? []) note(o?.computeEnvironment);
    for (const o of (c.input.serviceEnvironmentOrder as any[] | undefined) ?? []) note(o?.serviceEnvironment);
  }
  return { calls, accountState };
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, arns: Record<string, string>, names: Record<string, string>): T {
  let s = JSON.stringify(v).replace(TOKEN_RE, (m, id: string) => {
    const x = arns[id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  for (const [k, x] of Object.entries(names)) s = s.split(k).join(x);
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, BatchClient>();
function client(conn: EmulatorConnection): BatchClient {
  let c = clientCache.get(conn);
  if (!c) {
    c = new BatchClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const arnOf = (kind: Kind, name: string) => `arn:aws:batch:${REGION}:${EMULATOR_ACCOUNT}:${ARN_KIND[kind]}/${name}`;

/** 往復比較用: 名前で書いたコンピューティング環境は ARN で戻るので ARN にし、空のリストは比較しない。 */
export function roundTripView(kind: Kind, input: Record<string, unknown>): Record<string, unknown> {
  const strip = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(strip);
    if (!isObj(v)) return v;
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) if (!(Array.isArray(x) && x.length === 0)) o[k] = strip(x);
    return o;
  };
  const out = strip(input) as Record<string, any>;
  const asArn = (k: Kind, v: unknown) => (typeof v === 'string' && !v.startsWith('arn:') ? arnOf(k, v) : v);
  if (kind === 'jq') {
    if (Array.isArray(out.computeEnvironmentOrder)) {
      out.computeEnvironmentOrder = out.computeEnvironmentOrder.map((o: any) => ({ ...o, computeEnvironment: asArn('ce', o.computeEnvironment) }));
    }
    if (Array.isArray(out.serviceEnvironmentOrder)) {
      out.serviceEnvironmentOrder = out.serviceEnvironmentOrder.map((o: any) => ({ ...o, serviceEnvironment: asArn('se', o.serviceEnvironment) }));
    }
  }
  return out;
}

interface Created { readonly kind: Kind; readonly logicalId: string; readonly input: Record<string, unknown>; readonly arn: string }

/** VALID / INVALID になるまで待つ（CloudFormation は VALID まで待ち、INVALID を作成失敗にする）。 */
async function settle(c: BatchClient, kind: 'ce' | 'jq' | 'se', arn: string): Promise<{ status?: string; reason?: string; got?: any }> {
  for (let i = 0; i < 120; i++) {
    let got: any;
    if (kind === 'ce') got = (await c.send(new DescribeComputeEnvironmentsCommand({ computeEnvironments: [arn] }))).computeEnvironments?.[0];
    else if (kind === 'jq') got = (await c.send(new DescribeJobQueuesCommand({ jobQueues: [arn] }))).jobQueues?.[0];
    else got = (await c.send(new DescribeServiceEnvironmentsCommand({ serviceEnvironments: [arn] }))).serviceEnvironments?.[0];
    const status = got?.status;
    if (status !== 'CREATING' && status !== 'UPDATING') return { status, reason: got?.statusReason, got };
    await sleep(250);
  }
  return { status: 'CREATING' };
}

/** 消して、消えるまで待つ（残すとエミュレータの上限と名前の衝突で後の変異体が偽の疑いになる）。 */
async function remove(c: BatchClient, kind: Kind, arn: string): Promise<void> {
  if (kind === 'jd') { await c.send(new DeregisterJobDefinitionCommand({ jobDefinition: arn })); return; }
  if (kind === 'sp') { await c.send(new DeleteSchedulingPolicyCommand({ arn })); return; }
  if (kind === 'cr') { await c.send(new DeleteConsumableResourceCommand({ consumableResource: arn })); return; }
  if (kind === 'ce' || kind === 'jq' || kind === 'se') {
    await settle(c, kind, arn).catch(() => undefined);
    if (kind === 'ce') await c.send(new UpdateComputeEnvironmentCommand({ computeEnvironment: arn, state: 'DISABLED' })).catch(() => undefined);
    else if (kind === 'jq') await c.send(new UpdateJobQueueCommand({ jobQueue: arn, state: 'DISABLED' })).catch(() => undefined);
    else await c.send(new UpdateServiceEnvironmentCommand({ serviceEnvironment: arn, state: 'DISABLED' })).catch(() => undefined);
    await settle(c, kind, arn).catch(() => undefined);
    for (let i = 0; ; i++) {
      try {
        if (kind === 'ce') await c.send(new DeleteComputeEnvironmentCommand({ computeEnvironment: arn }));
        else if (kind === 'jq') await c.send(new DeleteJobQueueCommand({ jobQueue: arn }));
        else await c.send(new DeleteServiceEnvironmentCommand({ serviceEnvironment: arn }));
        break;
      } catch (e) {
        if (i >= 40) throw e;
        await sleep(250);
      }
    }
    for (let i = 0; i < 120; i++) {
      const s = await settle(c, kind, arn).catch(() => ({ status: undefined }));
      if (s.status === undefined || s.status === 'DELETED') return;
      await sleep(250);
    }
  }
}

async function create(c: BatchClient, kind: Kind, input: Record<string, unknown>): Promise<string> {
  switch (kind) {
    case 'sp': return String((await c.send(new CreateSchedulingPolicyCommand(input as any))).arn);
    case 'cr': return String((await c.send(new CreateConsumableResourceCommand(input as any))).consumableResourceArn);
    case 'se': return String((await c.send(new CreateServiceEnvironmentCommand(input as any))).serviceEnvironmentArn);
    case 'ce': return String((await c.send(new CreateComputeEnvironmentCommand(input as any))).computeEnvironmentArn);
    case 'jq': return String((await c.send(new CreateJobQueueCommand(input as any))).jobQueueArn);
    default: return String((await c.send(new RegisterJobDefinitionCommand(input as any))).jobDefinitionArn);
  }
}

async function describe(c: BatchClient, kind: Kind, arn: string): Promise<any> {
  switch (kind) {
    case 'sp': return (await c.send(new DescribeSchedulingPoliciesCommand({ arns: [arn] }))).schedulingPolicies?.[0] ?? {};
    case 'cr': return c.send(new DescribeConsumableResourceCommand({ consumableResource: arn }));
    case 'jd': return (await c.send(new DescribeJobDefinitionsCommand({ jobDefinitions: [arn] }))).jobDefinitions?.[0] ?? {};
    default: return (await settle(c, kind, arn)).got ?? {};
  }
}

/** テンプレートの外のものの最小の形（アカウントの状態の代わり）。 */
function accountStateInput(kind: 'ce' | 'sp' | 'se', name: string): Record<string, unknown> {
  if (kind === 'sp') return { name };
  if (kind === 'se') return { serviceEnvironmentName: name, serviceEnvironmentType: 'SAGEMAKER_TRAINING', capacityLimits: [{ maxCapacity: 1, capacityUnit: 'NUM_INSTANCES' }] };
  return {
    computeEnvironmentName: name,
    type: 'MANAGED',
    computeResources: { type: 'FARGATE', maxvCpus: 4, subnets: [standIn(SUBNET, 'AccountState')], securityGroupIds: [standIn(SG, 'AccountState')] },
  };
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: BatchApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = client(conn);
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const hex = randomBytes(4).toString('hex');
  const arns: Record<string, string> = {};
  const names: Record<string, string> = {};
  for (const r of input.calls) names[nameToken(r.logicalId)] = `cdkpf-${r.logicalId}-${hex}`;
  try {
    for (const a of input.accountState) {
      try {
        const arn = await create(c, a.kind, accountStateInput(a.kind, a.name));
        cleanup.push(() => remove(c, a.kind, arn));
        if (a.kind !== 'sp') await settle(c, a.kind, arn);
      } catch (e) {
        return fail(`account state ${a.kind} ${a.name}`, e);
      }
    }
    const created: Created[] = [];
    for (const r of input.calls) {
      let send: Record<string, unknown>;
      try {
        send = replaceTokens(r.input, arns, names);
      } catch (e) {
        return fail('tokens', e);
      }
      let arn: string;
      try {
        arn = await create(c, r.kind, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      cleanup.push(() => remove(c, r.kind, arn));
      if (r.kind === 'ce' || r.kind === 'jq' || r.kind === 'se') {
        let s: { status?: string; reason?: string };
        try {
          s = await settle(c, r.kind, arn);
        } catch (e) {
          return fail('describe', e);
        }
        if (s.status === 'INVALID') return { outcome: 'rejected', errorCode: 'INVALID', errorMessage: String(s.reason ?? '') };
        if (s.status !== 'VALID') return { outcome: 'inconclusive', stage: 'settle', errorCode: String(s.status), errorMessage: String(s.reason ?? '') };
      }
      arns[r.logicalId] = arn;
      created.push({ kind: r.kind, logicalId: r.logicalId, input: send, arn });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      let got: any;
      try {
        got = await describe(c, x.kind, x.arn);
      } catch (e) {
        return fail('get', e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.kind, x.input)), canonicalJson(got), `${x.logicalId}.`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするリソース（`Main`、無ければ論理 ID 順で最初の Batch リソース）。 */
export function targetOf(template: any): string {
  const rs: Record<string, any> = template?.Resources ?? {};
  if (KIND_OF[rs.Main?.Type] !== undefined) return 'Main';
  const id = Object.keys(rs).sort().find((x) => KIND_OF[rs[x]?.Type] !== undefined);
  if (!id) throw new MapperError('no AWS::Batch resource');
  return id;
}

export function propsOf(template: any): Record<string, any> {
  const p = template.Resources[targetOf(template)].Properties;
  return isObj(p) ? p : {};
}

export function withProps(template: any, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[targetOf(template)].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Path = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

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

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  State: ['ENABLED', 'DISABLED', 'enabled'],
  AllocationStrategy: ['BEST_FIT', 'BEST_FIT_PROGRESSIVE', 'SPOT_CAPACITY_OPTIMIZED', 'SPOT_PRICE_CAPACITY_OPTIMIZED', 'best_fit'],
  ImageType: ['ECS_AL2', 'ECS_AL2_NVIDIA', 'ECS_AL2023', 'ECS_AL2023_NVIDIA', 'ECS_AL1', 'EKS_AL2', 'EKS_AL2_NVIDIA', 'EKS_AL2023', 'EKS_AL2023_NVIDIA', 'ecs_al2'],
  LogDriver: ['awslogs', 'fluentd', 'gelf', 'json-file', 'journald', 'logentries', 'syslog', 'splunk', 'awsfirelens', 'AWSLOGS'],
  Action: ['RETRY', 'EXIT', 'CANCEL', 'TERMINATE', 'retry'],
  JobQueueType: ['ECS', 'ECS_FARGATE', 'EKS', 'SAGEMAKER_TRAINING', 'ecs'],
  ServiceEnvironmentType: ['SAGEMAKER_TRAINING', 'sagemaker_training'],
  CapacityUnit: ['NUM_INSTANCES', 'num_instances'],
  ResourceType: ['REPLENISHABLE', 'NON_REPLENISHABLE', 'replenishable'],
  TransitEncryption: ['ENABLED', 'DISABLED', 'enabled'],
  Iam: ['ENABLED', 'DISABLED'],
  AssignPublicIp: ['ENABLED', 'DISABLED'],
  OperatingSystemFamily: ['LINUX', 'WINDOWS_SERVER_2019_FULL', 'WINDOWS_SERVER_2019_CORE', 'WINDOWS_SERVER_2022_FULL', 'WINDOWS_SERVER_2022_CORE', 'linux'],
  CpuArchitecture: ['X86_64', 'ARM64', 'arm64'],
  DnsPolicy: ['Default', 'ClusterFirst', 'ClusterFirstWithHostNet', 'None'],
  ImagePullPolicy: ['Always', 'IfNotPresent', 'Never', 'always'],
  Medium: ['', 'Memory', 'memory'],
  IpcMode: ['host', 'task', 'none'],
  PidMode: ['host', 'task', 'none'],
  Condition: ['START', 'COMPLETE', 'SUCCESS', 'HEALTHY', 'start'],
  PlatformVersion: ['LATEST', '1.4.0', '1.3.0'],
  IdleResourceAssignmentStrategy: ['FIFO', 'fifo'],
};
/** 親のキーで決まる Type の列挙（場所ごとに意味が違う）。 */
const TYPE_ENUMS: Record<string, unknown[]> = {
  '': ['MANAGED', 'UNMANAGED', 'managed', 'container', 'multinode', 'Container'],
  ComputeResources: ['EC2', 'SPOT', 'FARGATE', 'FARGATE_SPOT', 'ec2'],
  ResourceRequirements: ['VCPU', 'MEMORY', 'GPU', 'vcpu'],
  FirelensConfiguration: ['fluentbit', 'fluentd'],
};
const PLATFORM_CAPABILITIES: unknown[][] = [['EC2'], ['FARGATE'], ['EC2', 'FARGATE'], ['FARGATE', 'FARGATE'], []];
const FARGATE_VCPU = ['0.25', '0.5', '1', '2', '4', '8', '16'];
const FARGATE_MEMORY = ['512', '1024', '2048', '3072', '4096', '5120', '8192', '16384', '30720', '32768', '61440', '122880', '123904'];

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number') for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v)) for (const n of numberSamples(Number(v))) yield ['number', setAt(base, at, String(n))];
    if (typeof v === 'string' && /^\d+\.\d+$/.test(v)) for (const n of ['0', '0.1', '1', String(Number(v) * 2)]) if (n !== v) yield ['number', setAt(base, at, n)];
    const parentKey = (at.length === 1 ? '' : [...at.slice(0, -1)].reverse().find((k) => typeof k === 'string')) as string | undefined;
    const enums = key === 'Type' && parentKey !== undefined ? TYPE_ENUMS[parentKey] : ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
  }
  if (Array.isArray(base.PlatformCapabilities)) {
    for (const pc of PLATFORM_CAPABILITIES) yield ['platform', { ...clone(base), PlatformCapabilities: pc }];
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
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

const NAMES = ['a'.repeat(128), 'a'.repeat(129), 'a b', 'a.b', 'a_b-C9', '-a', '_a', ''];
const NAME_KEYS = ['ComputeEnvironmentName', 'JobQueueName', 'JobDefinitionName', 'Name', 'ConsumableResourceName', 'ServiceEnvironmentName'];

/** 名前の文字種と長さの両側。 */
function* gNames(base: P): Gen {
  for (const k of NAME_KEYS) if (k in base) for (const n of NAMES) yield ['name', { ...clone(base), [k]: n }];
}

/** Fargate の vCPU とメモリの組（ResourceRequirements の VCPU / MEMORY を総当たり）。 */
function* gFargate(base: P): Gen {
  const rr: any[] | undefined = base.ContainerProperties?.ResourceRequirements;
  if (!Array.isArray(rr)) return;
  const vi = rr.findIndex((x) => x?.Type === 'VCPU');
  const mi = rr.findIndex((x) => x?.Type === 'MEMORY');
  if (vi < 0 || mi < 0) return;
  for (const cpu of FARGATE_VCPU) {
    for (const mem of FARGATE_MEMORY) {
      const w = setAt(setAt(base, ['ContainerProperties', 'ResourceRequirements', vi, 'Value'], cpu), ['ContainerProperties', 'ResourceRequirements', mi, 'Value'], mem);
      yield ['fargate-size', w];
    }
  }
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const batch: ApiFamily = {
  name: 'batch',
  resourceTypes: [CE, JQ, JD, SP, CR, SE],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-batch-')).sort(),
  translationLoss: {},
  notApplicable: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const base = clone(propsOf(pass));
    let failProps: P | undefined;
    try { failProps = targetOf(fail) === targetOf(pass) && fail.Resources[targetOf(fail)].Type === pass.Resources[targetOf(pass)].Type ? propsOf(fail) : undefined; } catch { failProps = undefined; }
    if (failProps) for (const [kind, p] of gFromFail(base, failProps)) yield [kind, withProps(pass, p)];
    for (const g of GENERIC) for (const [kind, p] of g(base)) yield [kind, withProps(pass, p)];
    if (/^pf-batch-(fargate-cpu-memory|jd-memory-minimum|jd-resource-requirements-vcpu-min)$/.test(ruleId)) {
      for (const [kind, p] of gFargate(base)) yield [kind, withProps(pass, p)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    const id = targetOf(template);
    const props = propsOf(template);
    for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, deleteAt(props, at))];
  },
  focus: (template) => {
    try {
      return propsOf(template);
    } catch (e) {
      return String((e as Error).message);
    }
  },
};
