/**
 * emulator-sweep の ECS タスク定義ファミリー（AWS::ECS::TaskDefinition -> RegisterTaskDefinition、
 * AWS::ECS::Cluster -> CreateCluster）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートが定義する前提のリソースを API で先に作り、そのあと
 * クラスター、タスク定義の順に論理 ID 順で作る:
 *   AWS::IAM::Role              -> CreateRole + Policies を PutRolePolicy + ManagedPolicyArns を AttachRolePolicy
 *                                  （名前は `cdkpf-<論理 ID>-<乱数>`。エミュレータ 1.0.1111 の RegisterTaskDefinition は
 *                                  ロールが在るかを見ないが、テンプレートが書くとおりに作っておく）
 *   AWS::Logs::LogGroup         -> CreateLogGroup（名前が無ければ `cdkpf-<論理 ID>-<乱数>`）
 *   AWS::SecretsManager::Secret -> CreateSecret（GenerateSecretString は決定的な値にする）
 *   AWS::ECS::Cluster           -> CreateCluster。名前が無ければ `cdkpf-<論理 ID>-<乱数>`（API だけなら名前なしは
 *                                  `default` クラスターになるが、CloudFormation は名前を生成して送る）。DescribeClusters
 *                                  （CONFIGURATIONS / SETTINGS / TAGS）で往復を確かめ、DeleteCluster で消す。
 *   AWS::ECS::TaskDefinition    -> RegisterTaskDefinition。Family が無ければ `cdkpf-<論理 ID>-<乱数>`（CloudFormation は
 *                                  スタック名と論理 ID から生成する。エミュレータは 1 ファミリーに 512 リビジョンまでで、
 *                                  DeleteTaskDefinitions で消しても数が戻らないので、書かれた Family の変異体を何百も回すときは
 *                                  エミュレータを起動し直す）。DescribeTaskDefinition（TAGS）で往復を確かめ、
 *                                  DeregisterTaskDefinition + DeleteTaskDefinitions で消す。
 * ほかのリソースタイプ（ECS サービス、EFS、ロードバランサー……）は MapperError。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-ecs の RegisterTaskDefinitionRequest$ / CreateClusterRequest$ スキーマ）を
 * たどって写す。CloudFormation の名前（PascalCase）の先頭を小文字にしたものが API の名前で、違うのは RENAMES だけ
 * （CloudFormation のレジストリスキーマと SDK のモデルを機械的に突き合わせて見つけた 7 つ、2026-12-10、client-ecs 3.1188.0）。
 * 先頭が小文字の項目（API の名前をそのまま書いたもの）と、モデルに無い項目は MapperError。map 型（DockerLabels、
 * LogConfiguration.Options、DriverOpts など）のキーはそのまま送る。数値と真偽値は CloudFormation と同じく文字列でも受け、
 * API の型に直す。
 *
 * 参照: Ref / Fn::GetAtt Arn / Fn::Sub（${Logical} / ${Logical.Arn} / 擬似パラメータ）/ Fn::Join は、作ったものの値に
 * 置き換えるトークンにする（API 入力の重複排除・JSONL にはトークンのまま残る）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CloudWatchLogsClient, CreateLogGroupCommand, DeleteLogGroupCommand } from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as ecsSdk from '@aws-sdk/client-ecs';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateClusterCommand, DeleteClusterCommand, DeleteTaskDefinitionsCommand, DeregisterTaskDefinitionCommand, DescribeClustersCommand,
  DescribeTaskDefinitionCommand, ECSClient, RegisterTaskDefinitionCommand,
} from '@aws-sdk/client-ecs';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AttachRolePolicyCommand, CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, DetachRolePolicyCommand, IAMClient, PutRolePolicyCommand,
} from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateSecretCommand, DeleteSecretCommand, SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const TD = 'AWS::ECS::TaskDefinition';
export const CLUSTER = 'AWS::ECS::Cluster';
const ROLE = 'AWS::IAM::Role';
const LOG_GROUP = 'AWS::Logs::LogGroup';
const SECRET = 'AWS::SecretsManager::Secret';
const REGION = 'us-east-1';
const EMULATOR_ACCOUNT = '000000000000';
/** テンプレートが自分のアカウントとして書く ID（エンジンの評価と同じ）。 */
const TEMPLATE_ACCOUNT = '123456789012';

export const refToken = (id: string) => `\${cdkpf:ref:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(ref|arn):([^}]+)\}/g;
/** CloudFormation が生成する名前の代わり（API 入力は決定的に、call で乱数に替える）。 */
export const nameToken = (id: string) => `cdkpf-${id}-NAME`;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

// ---------------------------------------------------------------- intrinsics

const REF_TYPES = new Set([ROLE, LOG_GROUP, SECRET, CLUSTER, TD]);
const ARN_TYPES = new Set([ROLE, LOG_GROUP, SECRET, CLUSTER]);

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': TEMPLATE_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** 値の中の組み込み関数を解決する（擬似パラメータと、テンプレートの前提リソースへの参照）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const typeOf = (id: unknown) => (typeof id === 'string' ? resources[id]?.Type : undefined);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    if (REF_TYPES.has(typeOf(v.Ref))) return refToken(v.Ref);
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    if (attr === 'Arn' && ARN_TYPES.has(typeOf(id))) return arnToken(id);
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      if (attr === undefined && REF_TYPES.has(typeOf(id))) return refToken(id);
      if (attr === 'Arn' && ARN_TYPES.has(typeOf(id))) return arnToken(id);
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

function literal(v: unknown, resources: Record<string, any>, where: string): string {
  const r = resolveValue(v, resources, where);
  if (typeof r === 'string') return r;
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/**
 * CloudFormation の名前の先頭を小文字にしても API の名前にならない項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。
 * CloudFormation のレジストリスキーマ（aws-ecs-taskdefinition / aws-ecs-cluster）と SDK のモデルを機械的に突き合わせて見つけたもの
 * （2026-12-10、client-ecs 3.1188.0）。
 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  ProxyConfiguration: { ProxyConfigurationProperties: 'properties' },
  Volume: {
    EFSVolumeConfiguration: 'efsVolumeConfiguration',
    S3FilesVolumeConfiguration: 's3filesVolumeConfiguration',
    FSxWindowsFileServerVolumeConfiguration: 'fsxWindowsFileServerVolumeConfiguration',
  },
  EFSVolumeConfiguration: { FilesystemId: 'fileSystemId' },
  EFSAuthorizationConfig: { IAM: 'iam' },
  CreateClusterRequest: { ClusterSettings: 'settings' },
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  // [() => Shape$, traits]（sensitive など）
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  // [0, ns, name, traits, base]（トレイト付きの単純型）
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** map のキーは写さない（DockerLabels などのキーはユーザーの値）。 */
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
  // 3 = 構造体、4 = union（SharingStrategy など。どちらも名前と型の並び）
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const renames = RENAMES[s[2]] ?? {};
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const api = renames[k] ?? (/^[A-Z]/.test(k) ? k[0].toLowerCase() + k.slice(1) : undefined);
      const i = api === undefined ? -1 : names.indexOf(api);
      // 先頭が小文字（API の綴り）、モデルに無い、改名される項目を API の綴りから逆算した名前（Properties など）は受けない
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

const TD_SCHEMA = (ecsSdk as any)['RegisterTaskDefinitionRequest$'];
const CLUSTER_SCHEMA = (ecsSdk as any)['CreateClusterRequest$'];

// ---------------------------------------------------------------- mapper

export type Prereq =
  | { readonly kind: 'role'; readonly assume: string; readonly policies: { name: string; document: string }[]; readonly managed: string[] }
  | { readonly kind: 'logGroup'; readonly name?: string }
  | { readonly kind: 'secret'; readonly name?: string; readonly value: string };

export interface ResourceCall { readonly logicalId: string; readonly input: Record<string, unknown> }

export interface EcsApiInput {
  readonly prerequisites: Record<string, Prereq>;
  readonly clusters: ResourceCall[];
  readonly taskDefinitions: ResourceCall[];
}

const doc = (v: unknown, resources: Record<string, any>, where: string): string => {
  if (typeof v === 'string') return v;
  if (isObj(v)) return JSON.stringify(resolveValue(v, resources, where));
  throw new MapperError(`${where}: not a policy document`);
};

export function mapPrereq(type: string, props: unknown, resources: Record<string, any>, where: string): Prereq {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${where}: not an object`);
  const lit = (k: string) => literal(p[k], resources, `${where}.${k}`);
  switch (type) {
    case ROLE: {
      // 名前は付け直す（RoleName は書かれていても使わない: 消したロール名の再利用で失敗しないように）
      only(p, ['AssumeRolePolicyDocument', 'ManagedPolicyArns', 'Policies', 'RoleName', 'Description', 'Path'], where);
      if (p.AssumeRolePolicyDocument === undefined) throw new MapperError(`${where}: AssumeRolePolicyDocument is required`);
      const policies = p.Policies ?? [];
      const managed = p.ManagedPolicyArns ?? [];
      if (!Array.isArray(policies)) throw new MapperError(`${where}.Policies: not a list`);
      if (!Array.isArray(managed)) throw new MapperError(`${where}.ManagedPolicyArns: not a list`);
      return {
        kind: 'role',
        assume: doc(p.AssumeRolePolicyDocument, resources, `${where}.AssumeRolePolicyDocument`),
        policies: policies.map((x: unknown, i: number) => {
          const w = `${where}.Policies[${i}]`;
          if (!isObj(x)) throw new MapperError(`${w}: not an object`);
          only(x, ['PolicyName', 'PolicyDocument'], w);
          return { name: literal(x.PolicyName, resources, `${w}.PolicyName`), document: doc(x.PolicyDocument, resources, `${w}.PolicyDocument`) };
        }),
        managed: managed.map((x: unknown, i: number) => literal(x, resources, `${where}.ManagedPolicyArns[${i}]`)),
      };
    }
    case LOG_GROUP:
      only(p, ['LogGroupName', 'RetentionInDays'], where);
      return { kind: 'logGroup', ...(p.LogGroupName === undefined ? {} : { name: lit('LogGroupName') }) };
    case SECRET: {
      only(p, ['Name', 'SecretString', 'GenerateSecretString', 'Description'], where);
      if (p.SecretString !== undefined && p.GenerateSecretString !== undefined) throw new MapperError(`${where}: SecretString and GenerateSecretString`);
      // 値はタスク定義の判定に効かない。GenerateSecretString は決定的な値にする
      const value = p.SecretString !== undefined ? lit('SecretString') : 'cdkpfGeneratedPassword1';
      return { kind: 'secret', ...(p.Name === undefined ? {} : { name: lit('Name') }), value };
    }
    default:
      throw new MapperError(`${where}: resource type ${type} is not mapped`);
  }
}

export function mapTaskDefinition(props: unknown, logicalId: string, resources: Record<string, any> = {}): Record<string, unknown> {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const input = toShape(resolveValue(p, resources, `${logicalId}.Properties`), TD_SCHEMA, `${logicalId}.Properties`) as Record<string, unknown>;
  // Family は API では必須。CloudFormation は書かれていなければスタック名と論理 ID から生成する
  // （呼び出しごとに乱数に替える: エミュレータ 1.0.1111 は 1 つのファミリーに 512 リビジョンまでしか持たず、消しても数が戻らない）
  if (input.family === undefined) input.family = nameToken(logicalId);
  return input;
}

export function mapCluster(props: unknown, logicalId: string, resources: Record<string, any> = {}): Record<string, unknown> {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const input = toShape(resolveValue(p, resources, `${logicalId}.Properties`), CLUSTER_SCHEMA, `${logicalId}.Properties`) as Record<string, unknown>;
  if (input.clusterName === undefined) input.clusterName = nameToken(logicalId);
  return input;
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

export function toApiInput(template: any): EcsApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'], 'template');
  const resources: Record<string, any> = template.Resources;
  const out: { prerequisites: Record<string, Prereq>; clusters: ResourceCall[]; taskDefinitions: ResourceCall[] } = {
    prerequisites: {}, clusters: [], taskDefinitions: [],
  };
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, TOP_FIELDS, id);
    const type = String(r.Type);
    if (type === TD) out.taskDefinitions.push({ logicalId: id, input: mapTaskDefinition(r.Properties, id, resources) });
    else if (type === CLUSTER) out.clusters.push({ logicalId: id, input: mapCluster(r.Properties, id, resources) });
    else out.prerequisites[id] = mapPrereq(type, r.Properties, resources, id);
  }
  if (!out.clusters.length && !out.taskDefinitions.length) throw new MapperError('no AWS::ECS::TaskDefinition or AWS::ECS::Cluster');
  return out;
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, refs: Record<string, string>, arns: Record<string, string>, names: Record<string, string>): T {
  let s = JSON.stringify(v).replace(TOKEN_RE, (m, kind: string, id: string) => {
    const x = kind === 'ref' ? refs[id] : arns[id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  for (const [k, x] of Object.entries(names)) s = s.split(k).join(x);
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { ecs: ECSClient; iam: IAMClient; logs: CloudWatchLogsClient; sm: SecretsManagerClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      ecs: new ECSClient(clientConfig(conn)),
      iam: new IAMClient({ ...clientConfig(conn), region: 'us-east-1' }),
      logs: new CloudWatchLogsClient(clientConfig(conn)),
      sm: new SecretsManagerClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

/** 往復比較用: タグは別に読むので外し、空のリストは比較しない（サービスが空のリストを返さない項目がある）。 */
export function roundTripView(input: Record<string, unknown>): Record<string, unknown> {
  const { tags: _t, ...rest } = input;
  const strip = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(strip);
    if (!isObj(v)) return v;
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) if (!(Array.isArray(x) && x.length === 0)) o[k] = strip(x);
    return o;
  };
  return strip(rest) as Record<string, unknown>;
}

/**
 * クラスターを消す。キャパシティプロバイダーを付けたクラスターは作った直後しばらく消せない（エミュレータ 1.0.1111 で実測:
 * 消し損ねたクラスターが残り、64 個の上限に当たって以降の CreateCluster がすべて断られた）ので、消えるまで待つ。
 */
async function deleteCluster(ecs: ECSClient, arn: string): Promise<void> {
  for (let i = 0; ; i++) {
    try {
      await ecs.send(new DeleteClusterCommand({ cluster: arn }));
      return;
    } catch (e) {
      if (serviceError(e)?.code === 'ClusterNotFoundException' || i >= 40) throw e;
      await new Promise((r) => setTimeout(r, 250));
    }
  }
}

const byKey = (xs: any[]) => [...xs].sort((a, b) => String(a.key).localeCompare(String(b.key)));

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: EcsApiInput;
  try {
    input = toApiInput(template);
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
    // エミュレータ自身の上限（1 ファミリー 512 リビジョン）。テンプレートの判定ではない
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const hex = randomBytes(4).toString('hex');
  const refs: Record<string, string> = {};
  const arns: Record<string, string> = {};
  const names: Record<string, string> = {};
  try {
    for (const [id, p] of Object.entries(input.prerequisites)) {
      try {
        if (p.kind === 'role') {
          const name = `cdkpf-${id}-${hex}`.slice(0, 64);
          const r = await c.iam.send(new CreateRoleCommand({ RoleName: name, AssumeRolePolicyDocument: p.assume }));
          cleanup.push(() => c.iam.send(new DeleteRoleCommand({ RoleName: name })));
          for (const pol of p.policies) {
            await c.iam.send(new PutRolePolicyCommand({ RoleName: name, PolicyName: pol.name, PolicyDocument: replaceTokens(pol.document, refs, arns, names) }));
            cleanup.push(() => c.iam.send(new DeleteRolePolicyCommand({ RoleName: name, PolicyName: pol.name })));
          }
          for (const arn of p.managed) {
            await c.iam.send(new AttachRolePolicyCommand({ RoleName: name, PolicyArn: arn }));
            cleanup.push(() => c.iam.send(new DetachRolePolicyCommand({ RoleName: name, PolicyArn: arn })));
          }
          refs[id] = name;
          arns[id] = String(r.Role?.Arn);
        } else if (p.kind === 'logGroup') {
          const name = p.name ?? `cdkpf-${id}-${hex}`;
          await c.logs.send(new CreateLogGroupCommand({ logGroupName: name }));
          cleanup.push(() => c.logs.send(new DeleteLogGroupCommand({ logGroupName: name })));
          refs[id] = name;
          arns[id] = `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:${name}:*`;
        } else {
          const name = p.name ?? `cdkpf-${id}-${hex}`;
          const r = await c.sm.send(new CreateSecretCommand({ Name: name, SecretString: p.value }));
          cleanup.push(() => c.sm.send(new DeleteSecretCommand({ SecretId: String(r.ARN), ForceDeleteWithoutRecovery: true })));
          refs[id] = String(r.ARN);
          arns[id] = String(r.ARN);
        }
      } catch (e) {
        return fail(`prerequisite ${id}`, e);
      }
    }
    for (const r of [...input.clusters, ...input.taskDefinitions]) names[nameToken(r.logicalId)] = `cdkpf-${r.logicalId}-${hex}`;
    const created: { kind: 'cluster' | 'td'; logicalId: string; input: Record<string, unknown>; arn: string }[] = [];
    for (const cl of input.clusters) {
      let send: Record<string, unknown>;
      try {
        send = replaceTokens(cl.input, refs, arns, names);
      } catch (e) {
        return fail('tokens', e);
      }
      let arn: string;
      try {
        const r = await c.ecs.send(new CreateClusterCommand(send as any));
        arn = String(r.cluster?.clusterArn);
      } catch (e) {
        return reject(e, `create_cluster ${cl.logicalId}`);
      }
      cleanup.push(() => deleteCluster(c.ecs, arn));
      refs[cl.logicalId] = String(send.clusterName);
      arns[cl.logicalId] = arn;
      created.push({ kind: 'cluster', logicalId: cl.logicalId, input: send, arn });
    }
    for (const td of input.taskDefinitions) {
      let send: Record<string, unknown>;
      try {
        send = replaceTokens(td.input, refs, arns, names);
      } catch (e) {
        return fail('tokens', e);
      }
      let arn: string;
      try {
        const r = await c.ecs.send(new RegisterTaskDefinitionCommand(send as any));
        arn = String(r.taskDefinition?.taskDefinitionArn);
      } catch (e) {
        return reject(e, `register_task_definition ${td.logicalId}`);
      }
      cleanup.push(async () => {
        await c.ecs.send(new DeregisterTaskDefinitionCommand({ taskDefinition: arn }));
        await c.ecs.send(new DeleteTaskDefinitionsCommand({ taskDefinitions: [arn] }));
      });
      refs[td.logicalId] = arn;
      created.push({ kind: 'td', logicalId: td.logicalId, input: send, arn });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      const tags = Array.isArray(x.input.tags) ? x.input.tags as any[] : [];
      let got: Record<string, unknown>;
      let gotTags: any[];
      try {
        if (x.kind === 'td') {
          const r = await c.ecs.send(new DescribeTaskDefinitionCommand({ taskDefinition: x.arn, include: ['TAGS'] }));
          got = (r.taskDefinition ?? {}) as Record<string, unknown>;
          gotTags = r.tags ?? [];
        } else {
          const r = await c.ecs.send(new DescribeClustersCommand({ clusters: [x.arn], include: ['CONFIGURATIONS', 'SETTINGS', 'TAGS'] }));
          got = (r.clusters?.[0] ?? {}) as Record<string, unknown>;
          gotTags = r.clusters?.[0]?.tags ?? [];
        }
      } catch (e) {
        return fail('get', e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.input)), canonicalJson(got), `${x.logicalId}.`));
      if (tags.length) mismatches.push(...subsetMismatches(canonicalJson(byKey(tags)), canonicalJson(byKey(gotTags)), `${x.logicalId}.tags.`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするリソース（最初のタスク定義、無ければ最初のクラスター）。 */
export function targetOf(template: any): string {
  const rs: Record<string, any> = template?.Resources ?? {};
  const ids = Object.keys(rs).sort();
  const id = ids.find((x) => rs[x]?.Type === TD) ?? ids.find((x) => rs[x]?.Type === CLUSTER);
  if (!id) throw new MapperError('no AWS::ECS::TaskDefinition or AWS::ECS::Cluster');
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

/** 組み込み関数（Ref / Fn::*）の中は揺らさない（参照先が壊れるだけで、マッパーが受けない）。 */
const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

function leaves(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 6 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 6) return [];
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

/** 葉の値の代表（キー名ごと）。列挙は兄弟、数値は境界の両側。 */
const ENUMS: Record<string, unknown[]> = {
  NetworkMode: ['awsvpc', 'bridge', 'host', 'none', 'Awsvpc'],
  LogDriver: ['awslogs', 'awsfirelens', 'fluentd', 'json-file', 'splunk', 'syslog', 'gelf', 'journald', 'none', 'AWSLOGS'],
  Condition: ['START', 'COMPLETE', 'SUCCESS', 'HEALTHY', 'start'],
  PidMode: ['host', 'task', 'none'],
  IpcMode: ['host', 'task', 'none'],
  OperatingSystemFamily: ['LINUX', 'WINDOWS_SERVER_2019_FULL', 'WINDOWS_SERVER_2019_CORE', 'WINDOWS_SERVER_2022_CORE', 'linux'],
  CpuArchitecture: ['X86_64', 'ARM64', 'arm64'],
  TransitEncryption: ['ENABLED', 'DISABLED', 'enabled'],
  IAM: ['ENABLED', 'DISABLED'],
  Scope: ['task', 'shared'],
  Logging: ['NONE', 'DEFAULT', 'OVERRIDE'],
  CapacityProvider: ['FARGATE', 'FARGATE_SPOT', 'fargate'],
  Protocol: ['tcp', 'udp', 'TCP'],
  AppProtocol: ['http', 'http2', 'grpc'],
  IsolationMode: ['ISOLATED_SANDBOX', 'NONE', 'isolated_sandbox'],
  DeviceType: ['eia2.medium', 'eia1.medium'],
};
/** 親のキーで決まる列挙（Type は場所ごとに意味が違う）。 */
const TYPE_ENUMS: Record<string, unknown[]> = {
  EnvironmentFiles: ['s3', 'S3', 'ssm'],
  FirelensConfiguration: ['fluentbit', 'fluentd', 'FLUENTBIT'],
  ResourceRequirements: ['GPU', 'InferenceAccelerator', 'gpu'],
  PlacementConstraints: ['memberOf', 'distinctInstance'],
  ProxyConfiguration: ['APPMESH', 'appmesh'],
};
const COMPAT: unknown[][] = [['FARGATE'], ['EC2'], ['EXTERNAL'], ['MANAGED_INSTANCES'], ['EC2', 'FARGATE'], ['FARGATE', 'FARGATE'], []];
const FARGATE_CPU = ['256', '512', '1024', '2048', '4096', '8192', '16384'];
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
    if (typeof v === 'string' && /^\d+$/.test(v) && key !== 'Value') {
      for (const n of numberSamples(Number(v))) yield ['number', setAt(base, at, String(n))];
    }
    const parentKey = [...at.slice(0, -1)].reverse().find((k) => typeof k === 'string') as string | undefined;
    const enums = key === 'Type' && parentKey ? TYPE_ENUMS[parentKey] : ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
  }
  if (Array.isArray(base.RequiresCompatibilities)) {
    for (const c of COMPAT) yield ['compatibility', { ...clone(base), RequiresCompatibilities: c }];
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

/** 2 つ目のコンテナ（参照先の欠け・重複名など、コンテナ間の制約を揺らす）。 */
function* gContainers(base: P): Gen {
  const cs = base.ContainerDefinitions;
  if (!Array.isArray(cs) || !cs.length || !isObj(cs[0])) return;
  const c0 = cs[0];
  const add = (c: P) => ({ ...clone(base), ContainerDefinitions: [...clone(cs), c] });
  yield ['second-container', add({ ...clone(c0), Name: `${c0.Name}2`, Essential: false })];
  yield ['second-container', add({ ...clone(c0), Name: `${c0.Name}2`, Essential: true })];
  yield ['second-container', add({ Name: 'side', Image: c0.Image, Essential: false })];
  yield ['second-container', add({ Name: 'side', Image: c0.Image, Essential: false, Memory: 64 })];
  yield ['second-container', { ...clone(base), ContainerDefinitions: [] }];
}

function* gFargate(base: P): Gen {
  for (const cpu of FARGATE_CPU) {
    for (const mem of FARGATE_MEMORY) yield ['fargate-size', { ...clone(base), Cpu: cpu, Memory: mem }];
  }
}

const NAMES = ['a'.repeat(255), 'a'.repeat(256), 'a b', 'a.b', 'a_b-C9', '-a', ''];

/** 名前（Family / コンテナ名 / ClusterName）の文字種と長さの両側。 */
function* gNames(base: P): Gen {
  if ('Family' in base) for (const n of NAMES) yield ['name', { ...clone(base), Family: n }];
  if ('ClusterName' in base) for (const n of [...NAMES, 'default']) yield ['name', { ...clone(base), ClusterName: n }];
  const cs = base.ContainerDefinitions;
  if (Array.isArray(cs) && isObj(cs[0])) for (const n of NAMES) yield ['name', setAt(base, ['ContainerDefinitions', 0, 'Name'], n)];
}

const PROVIDER_SETS: unknown[][] = [[], ['FARGATE'], ['FARGATE_SPOT'], ['FARGATE', 'FARGATE_SPOT'], ['FARGATE', 'FARGATE'], ['NOPE']];
const STRATEGIES: unknown[][] = [
  [], [{ CapacityProvider: 'FARGATE', Weight: 1 }], [{ CapacityProvider: 'FARGATE', Weight: 0 }],
  [{ CapacityProvider: 'FARGATE', Weight: 0 }, { CapacityProvider: 'FARGATE_SPOT', Weight: 0 }],
  [{ CapacityProvider: 'FARGATE', Base: 1, Weight: 1 }, { CapacityProvider: 'FARGATE_SPOT', Base: 1, Weight: 1 }],
  [{ CapacityProvider: 'FARGATE', Base: 1, Weight: 1 }, { CapacityProvider: 'FARGATE_SPOT', Base: 0, Weight: 1 }],
  [{ CapacityProvider: 'FARGATE', Base: 100000, Weight: 1000 }], [{ CapacityProvider: 'FARGATE', Base: 100001, Weight: 1 }],
  [{ CapacityProvider: 'FARGATE', Weight: 1001 }], [{ CapacityProvider: 'FARGATE', Weight: 1 }, { CapacityProvider: 'FARGATE', Weight: 1 }],
  [{ CapacityProvider: 'FARGATE_SPOT', Weight: 1 }], [{ CapacityProvider: 'FARGATE' }],
];
const LOG_CONFIGS: (unknown | undefined)[] = [undefined, {}, { CloudWatchLogGroupName: 'cdkpf-exec' }, { S3BucketName: 'cdkpf-exec-bucket' },
  { CloudWatchLogGroupName: 'cdkpf-exec', CloudWatchEncryptionEnabled: true }, { S3BucketName: 'cdkpf-exec-bucket', S3EncryptionEnabled: true, S3KeyPrefix: 'p/' }];
const SETTINGS: unknown[][] = [[], [{ Name: 'containerInsights', Value: 'enabled' }], [{ Name: 'containerInsights', Value: 'disabled' }],
  [{ Name: 'containerInsights', Value: 'enhanced' }], [{ Name: 'containerInsights', Value: 'on' }], [{ Name: 'bogus', Value: 'enabled' }],
  [{ Name: 'containerInsights', Value: 'enabled' }, { Name: 'containerInsights', Value: 'disabled' }]];

/** クラスター: キャパシティプロバイダーと既定の戦略の組、ECS Exec のログ設定の組、クラスター設定。 */
function* gCluster(base: P): Gen {
  if (!('ContainerDefinitions' in base)) {
    for (const cps of PROVIDER_SETS) {
      for (const st of STRATEGIES) yield ['capacity-strategy', { ...clone(base), CapacityProviders: clone(cps), DefaultCapacityProviderStrategy: clone(st) }];
    }
    for (const logging of [undefined, 'NONE', 'DEFAULT', 'OVERRIDE', 'override']) {
      for (const lc of LOG_CONFIGS) {
        const ec: P = {};
        if (logging !== undefined) ec.Logging = logging;
        if (lc !== undefined) ec.LogConfiguration = clone(lc);
        yield ['execute-command', { ...clone(base), Configuration: { ExecuteCommandConfiguration: ec } }];
      }
    }
    for (const st of SETTINGS) yield ['cluster-settings', { ...clone(base), ClusterSettings: clone(st) }];
  }
}

const GENERIC = [gOmission, gValues, gDuplicates, gContainers, gNames, gCluster];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

/** タスク定義とクラスターのルール。サービス・タスクセット・キャパシティプロバイダーは別の API なので外す。 */
const OUT = /^pf-ecs-(service|svc|taskset|cp)-/;

export const ecsTaskDefinition: ApiFamily = {
  name: 'ecs-taskdefinition',
  resourceTypes: [TD, CLUSTER],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-ecs-') && !OUT.test(id)).sort(),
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
    try { failProps = propsOf(fail); } catch { failProps = undefined; }
    if (failProps && targetOf(fail) === targetOf(pass)) for (const [kind, p] of gFromFail(base, failProps)) yield [kind, withProps(pass, p)];
    for (const g of GENERIC) for (const [kind, p] of g(base)) yield [kind, withProps(pass, p)];
    if (ruleId === 'pf-ecs-fargate-task-cpu-memory' || ruleId === 'pf-ecs-fargate-windows-cpu-under-1vcpu') {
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
