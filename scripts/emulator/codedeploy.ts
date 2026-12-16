/**
 * emulator-sweep の CodeDeploy ファミリー（アプリケーション・デプロイ設定・デプロイグループ）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの CodeDeploy リソースを API で作る:
 *   AWS::CodeDeploy::Application      -> CreateApplication、GetApplication（+ ListTagsForResource）で往復、DeleteApplication
 *   AWS::CodeDeploy::DeploymentConfig -> CreateDeploymentConfig、GetDeploymentConfig で往復、DeleteDeploymentConfig
 *   AWS::CodeDeploy::DeploymentGroup  -> CreateDeploymentGroup、GetDeploymentGroup（+ ListTagsForResource）で往復、DeleteDeploymentGroup
 * 作る順はアプリケーション -> デプロイ設定 -> デプロイグループ（グループは両方を名前で参照する）、消すのはその逆。
 * 名前（ApplicationName / DeploymentConfigName / DeploymentGroupName）が無ければ CloudFormation と同じく生成する
 * （`cdkpf-<論理 ID>-<乱数>`）。書かれた名前はそのまま送る（`CodeDeployDefault` の予約語などの名前のルールを
 * 測るため）。前の呼び出しの残りと衝突しないよう、書かれた名前のアプリケーションとデプロイ設定は作る前に消す。
 *
 * 前提リソース:
 *   エミュレータ 1.0.1111 の CreateDeploymentGroup はサービスロールが在って codedeploy.amazonaws.com を信頼して
 *   いるかを見る（`InvalidRoleException: AWS CodeDeploy does not have the permissions required to assume the role`、
 *   無いロールでも ec2 だけを信頼するロールでも、2026-12-16 に実測）ので、bench の共有フィクスチャ
 *   `cdkpf-codesuite-probe` を codedeploy.amazonaws.com を信頼するロールとして接続ごとに 1 度だけ作る。
 *   AWS::SNS::Topic / AWS::AutoScaling::AutoScalingGroup / AWS::EC2::LaunchTemplate は作らずに形だけ正しい値で
 *   代える（スタンドイン）。エミュレータはトリガーの SNS トピック・Auto Scaling グループ・ELB / ターゲットグループの
 *   名前の在処を見ない（2026-12-16 に実測: どれも存在しない値で CreateDeploymentGroup が通った）。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-codedeploy の Create*Input$ スキーマ）をたどって写す。CloudFormation の
 * 名前そのもの（Tag / EC2TagFilter / TagFilter の Key・Value・Type は SDK でも大文字始まり）か、先頭を小文字にしたものが
 * API の名前で、違うのは RENAMES（ECSServices -> ecsServices）と、タグセットの形だけ: CloudFormation の
 * `Ec2TagSet.Ec2TagSetList[].Ec2TagGroup[]` / `OnPremisesTagSet.OnPremisesTagSetList[].OnPremisesTagGroup[]` は
 * API ではリストのリスト（`ec2TagSetList: [[...]]`）。CloudFormation のレジストリスキーマと SDK のモデルを機械的に
 * 突き合わせて見つけた（2026-12-16）。DeploymentGroup の `Deployment` は CloudFormation の別の呼び出し（CreateDeployment）
 * だったが、いまのハンドラーはこのプロパティそのものを拒む（`Property Deployment cannot be specified.`、monthly-verify
 * 2026-11）ので、このファミリーは送らずに MapperError。それ以外でモデルに無い項目と、名前の綴り違いも MapperError。
 *
 * 参照: Ref / Fn::GetAtt / Fn::Sub / Fn::Join。AWS::AccountId はエミュレータのアカウント（000000000000）。
 */
import { createHash, randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as cdSdk from '@aws-sdk/client-codedeploy';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CodeDeployClient, CreateApplicationCommand, CreateDeploymentConfigCommand, CreateDeploymentGroupCommand,
  DeleteApplicationCommand, DeleteDeploymentConfigCommand, DeleteDeploymentGroupCommand, GetApplicationCommand,
  GetDeploymentConfigCommand, GetDeploymentGroupCommand, ListTagsForResourceCommand,
} from '@aws-sdk/client-codedeploy';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, GetRoleCommand, IAMClient } from '@aws-sdk/client-iam';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const APPLICATION = 'AWS::CodeDeploy::Application';
export const DEPLOYMENT_CONFIG = 'AWS::CodeDeploy::DeploymentConfig';
export const DEPLOYMENT_GROUP = 'AWS::CodeDeploy::DeploymentGroup';
const TOPIC = 'AWS::SNS::Topic';
const ASG = 'AWS::AutoScaling::AutoScalingGroup';
const LAUNCH_TEMPLATE = 'AWS::EC2::LaunchTemplate';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
/** bench の共有フィクスチャ（bench/fixtures.sh）。テンプレートが ARN で名指しする。 */
export const FIXTURE_ROLE = 'cdkpf-codesuite-probe';
const CODEDEPLOY_TRUST = JSON.stringify({
  Version: '2012-10-17',
  Statement: [{ Effect: 'Allow', Principal: { Service: 'codedeploy.amazonaws.com' }, Action: 'sts:AssumeRole' }],
});

/** 作る順（アプリケーション -> デプロイ設定 -> デプロイグループ）。 */
export type Kind = 'app' | 'config' | 'group';
const KINDS: readonly Kind[] = ['app', 'config', 'group'];
const KIND_OF: Readonly<Record<string, Kind>> = { [APPLICATION]: 'app', [DEPLOYMENT_CONFIG]: 'config', [DEPLOYMENT_GROUP]: 'group' };
/** 種類ごとの API の名前の項目（CloudFormation が生成する）。 */
const NAME_FIELD: Readonly<Record<Kind, string>> = { app: 'applicationName', config: 'deploymentConfigName', group: 'deploymentGroupName' };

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

/** スタンドインの値（論理 ID から決定的に）。 */
const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);
export function standIn(type: string, id: string, attr?: string): string | undefined {
  switch (type) {
    case TOPIC:
      if (attr === undefined || attr === 'TopicArn') return `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:cdkpf-${id}-${hexOf(id, 8)}`;
      return attr === 'TopicName' ? `cdkpf-${id}-${hexOf(id, 8)}` : undefined;
    case ASG: return attr === undefined ? `cdkpf-${id}-${hexOf(id, 8)}` : undefined;
    case LAUNCH_TEMPLATE: return attr === undefined || attr === 'LaunchTemplateId' ? `lt-${hexOf(id, 17)}` : undefined;
    default: return undefined;
  }
}

/** 値の中の組み込み関数を解決する（擬似パラメータ、スタンドイン、作る CodeDeploy リソースの名前のトークン）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const typeOf = (id: unknown) => (typeof id === 'string' ? resources[id]?.Type : undefined);
  const ref = (id: string, attr?: string): string | undefined => {
    const t = typeOf(id);
    if (t === undefined) return undefined;
    // CodeDeploy の 3 種類は Ref が名前で、GetAtt は無い（DeploymentGroup の Id も CloudFormation の Ref と同じ名前）
    if (KIND_OF[t] !== undefined) return attr === undefined ? nameToken(id) : undefined;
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
 * CloudFormation の名前そのものでも先頭を小文字にしたものでも API の名前にならない項目（SDK の構造体名 ->
 * CloudFormation の名前 -> API の名前）。CloudFormation のレジストリスキーマ（aws-codedeploy-*）と SDK のモデルを
 * 機械的に突き合わせて見つけたもの（2026-12-16）。
 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  CreateDeploymentGroupInput: { ECSServices: 'ecsServices' },
};

/**
 * CloudFormation ではオブジェクトのリスト、API ではリストのリストになるタグセット（SDK の構造体名 -> CloudFormation の
 * リストの名前 -> 要素オブジェクトの唯一の項目）。
 */
export const NESTED_LISTS: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  EC2TagSet: { Ec2TagSetList: 'Ec2TagGroup' },
  OnPremisesTagSet: { OnPremisesTagSetList: 'OnPremisesTagGroup' },
};

/** CloudFormation にはあるがこのファミリーが送らない項目（SDK の構造体名 -> 項目 -> 理由）。 */
export const NOT_SENT: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  CreateDeploymentGroupInput: {
    Deployment: 'the CloudFormation handler refuses the Deployment property itself ("Property Deployment cannot be specified.", monthly-verify 2026-11)',
  },
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

function mapValues(v: unknown, elem: any, where: string): Record<string, unknown> {
  if (!isObj(v)) throw new MapperError(`${where}: not a map`);
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, elem, `${where}.${k}`)]));
}

/** SDK の構造体の項目名に CloudFormation の名前を当てる（そのまま -> RENAMES -> 先頭を小文字に）。 */
function apiName(k: string, names: readonly string[], renames: Readonly<Record<string, string>>): string | undefined {
  if (renames[k] !== undefined) return renames[k];
  if (!/^[A-Z]/.test(k)) return undefined;
  if (names.includes(k)) return k;
  const lower = k[0].toLowerCase() + k.slice(1);
  if (Object.values(renames).includes(lower)) return undefined;
  return names.includes(lower) ? lower : undefined;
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
    const nested = NESTED_LISTS[s[2]] ?? {};
    const notSent = NOT_SENT[s[2]] ?? {};
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (notSent[k] !== undefined) throw new MapperError(`${where}.${k} is not sent: ${notSent[k]}`);
      const api = apiName(k, names, renames);
      const i = api === undefined ? -1 : names.indexOf(api);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      if (api! in out) throw new MapperError(`${where}: ${k} given twice`);
      const inner = nested[k];
      if (inner !== undefined) {
        // CloudFormation: [{ <inner>: [...] }] -> API: [[...]]
        if (!Array.isArray(x)) throw new MapperError(`${where}.${k}: not a list`);
        const listOfLists = deref(types[i]);
        const elem = Array.isArray(listOfLists) && listOfLists[0] === 1 ? listOfLists[4] : listOfLists;
        out[api!] = x.map((o, j) => {
          const w = `${where}.${k}[${j}]`;
          if (!isObj(o)) throw new MapperError(`${w}: not an object`);
          const extra = Object.keys(o).filter((f) => f !== inner);
          if (extra.length) throw new MapperError(`unhandled fields in ${w}: ${extra.sort().join(', ')}`);
          // 中身の無いオブジェクトは空のグループとして送る（API の [[]]、エミュレータに判断させる）
          return o[inner] === undefined ? [] : toShape(o[inner], elem, `${w}.${inner}`);
        });
        continue;
      }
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
  app: (cdSdk as any)['CreateApplicationInput$'],
  config: (cdSdk as any)['CreateDeploymentConfigInput$'],
  group: (cdSdk as any)['CreateDeploymentGroupInput$'],
};

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly input: Record<string, unknown>;
  /** 名前をテンプレートが書いた（書いていなければ生成したトークン）。 */
  readonly namedInTemplate: boolean;
}

export interface CodeDeployApiInput {
  /** 作る順（種類の順、同じ種類の中は論理 ID 順）。 */
  readonly calls: ResourceCall[];
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const input = toShape(resolveValue(p, resources, `${logicalId}.Properties`), SCHEMA[kind], `${logicalId}.Properties`) as Record<string, unknown>;
  const nf = NAME_FIELD[kind];
  const namedInTemplate = input[nf] !== undefined;
  // 名前は API では必須。CloudFormation は書かれていなければ生成する
  if (!namedInTemplate) input[nf] = nameToken(logicalId);
  return { logicalId, kind, input, namedInTemplate };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];
const STAND_IN_TYPES = new Set([TOPIC, ASG, LAUNCH_TEMPLATE]);

export function toApiInput(template: any): CodeDeployApiInput {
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
  if (!calls.length) throw new MapperError('no AWS::CodeDeploy resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  return { calls };
}

/** 名前のトークンを実際の名前に置き換える。 */
export function replaceTokens<T>(v: T, names: Record<string, string>): T {
  let s = JSON.stringify(v);
  for (const [k, x] of Object.entries(names)) s = s.split(k).join(x);
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly cd: CodeDeployClient; readonly iam: IAMClient; fixture?: Promise<void> }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const cd = new CodeDeployClient(clientConfig(conn));
    localOnly(cd, host);
    const iam = new IAMClient(clientConfig(conn));
    localOnly(iam, host);
    c = { cd, iam };
    clientCache.set(conn, c);
  }
  return c;
}

/** bench の共有サービスロールを接続ごとに 1 度だけ作る（在ればそのまま）。 */
function ensureFixtureRole(c: Clients): Promise<void> {
  if (!c.fixture) {
    c.fixture = (async () => {
      try {
        await c.iam.send(new GetRoleCommand({ RoleName: FIXTURE_ROLE }));
      } catch {
        await c.iam.send(new CreateRoleCommand({ RoleName: FIXTURE_ROLE, AssumeRolePolicyDocument: CODEDEPLOY_TRUST }));
      }
    })();
    c.fixture.catch(() => { c.fixture = undefined; });
  }
  return c.fixture;
}

/**
 * 往復比較用: 空のリストは比較しない（Get が省くことがある）。タグは Get に無いので ListTagsForResource で別に比べる。
 * Auto Scaling グループは名前のリストで送り、`{ name, hook }` のリストで戻る（エミュレータで実測）ので名前だけを比べる。
 */
export function roundTripView(input: Record<string, unknown>): Record<string, unknown> {
  if (Array.isArray(input.autoScalingGroups)) input = { ...input, autoScalingGroups: input.autoScalingGroups.map((name) => ({ name })) };
  const strip = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(strip);
    if (!isObj(v)) return v;
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) if (!(Array.isArray(x) && x.length === 0)) o[k] = strip(x);
    return o;
  };
  const { tags: _t, ...rest } = input;
  return strip(rest) as Record<string, unknown>;
}

const arnOf = (kind: Kind, input: Record<string, unknown>): string | undefined => {
  if (kind === 'app') return `arn:aws:codedeploy:${REGION}:${EMULATOR_ACCOUNT}:application:${input.applicationName}`;
  if (kind === 'group') return `arn:aws:codedeploy:${REGION}:${EMULATOR_ACCOUNT}:deploymentgroup:${input.applicationName}/${input.deploymentGroupName}`;
  return undefined;
};

async function create(c: CodeDeployClient, kind: Kind, input: Record<string, unknown>): Promise<void> {
  if (kind === 'app') await c.send(new CreateApplicationCommand(input as any));
  else if (kind === 'config') await c.send(new CreateDeploymentConfigCommand(input as any));
  else await c.send(new CreateDeploymentGroupCommand(input as any));
}

async function describe(c: CodeDeployClient, kind: Kind, input: Record<string, unknown>): Promise<any> {
  if (kind === 'app') return (await c.send(new GetApplicationCommand({ applicationName: String(input.applicationName) }))).application ?? {};
  if (kind === 'config') return (await c.send(new GetDeploymentConfigCommand({ deploymentConfigName: String(input.deploymentConfigName) }))).deploymentConfigInfo ?? {};
  return (await c.send(new GetDeploymentGroupCommand({
    applicationName: String(input.applicationName), deploymentGroupName: String(input.deploymentGroupName),
  }))).deploymentGroupInfo ?? {};
}

async function remove(c: CodeDeployClient, kind: Kind, input: Record<string, unknown>): Promise<void> {
  if (kind === 'app') await c.send(new DeleteApplicationCommand({ applicationName: String(input.applicationName) }));
  else if (kind === 'config') await c.send(new DeleteDeploymentConfigCommand({ deploymentConfigName: String(input.deploymentConfigName) }));
  else {
    await c.send(new DeleteDeploymentGroupCommand({
      applicationName: String(input.applicationName), deploymentGroupName: String(input.deploymentGroupName),
    }));
  }
}

/**
 * エミュレータ 1.0.1111 は ECSServices の ECS サービスを、プラットフォームの確かめより先に引く（無いと `Could not load ECS
 * service information ... Cluster not found`、在っても CODE_DEPLOY コントローラーでなければ `must be configured for a
 * CODE_DEPLOY deployment controller`、2026-12-16 に実測）。本物の AWS は Server のグループに ECSServices があれば、存在しない
 * サービスでもプラットフォームの違いで拒む（pf-codedeploy-dg-ecs-services-requires-ecs-platform の bench）。CODE_DEPLOY の
 * ECS サービスはロードバランサーまで要るので作らず、アカウントの状態を引いただけの答えは拒否に数えない。
 */
export function isEcsLookup(code: string, message: string): boolean {
  return code === 'InvalidECSServiceException'
    && /Could not load ECS service information|must be configured for a CODE_DEPLOY deployment controller/.test(message);
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: CodeDeployApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.cd;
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
    if (isEcsLookup(se.code, se.message)) return { outcome: 'inconclusive', stage: 'ecs-lookup', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const hex = randomBytes(4).toString('hex');
  const names: Record<string, string> = {};
  for (const r of input.calls) names[nameToken(r.logicalId)] = `cdkpf-${r.logicalId}-${hex}`;
  try {
    try {
      await ensureFixtureRole(cs);
    } catch (e) {
      return fail('fixture role', e);
    }
    const created: { kind: Kind; logicalId: string; input: Record<string, unknown> }[] = [];
    for (const r of input.calls) {
      const send = replaceTokens(r.input, names);
      // 書かれた名前は前の呼び出しの残りと衝突しうるので先に消す（無ければ何もしない）
      if (r.namedInTemplate && r.kind !== 'group') await remove(c, r.kind, send).catch(() => undefined);
      try {
        await create(c, r.kind, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      cleanup.push(() => remove(c, r.kind, send));
      created.push({ kind: r.kind, logicalId: r.logicalId, input: send });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      let got: any;
      try {
        got = await describe(c, x.kind, x.input);
      } catch (e) {
        return fail('get', e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.input)), canonicalJson(got), `${x.logicalId}.`));
      const arn = arnOf(x.kind, x.input);
      const tags = x.input.tags;
      if (arn !== undefined && Array.isArray(tags) && tags.length) {
        let got2: any;
        try {
          got2 = (await c.send(new ListTagsForResourceCommand({ ResourceArn: arn }))).Tags ?? [];
        } catch (e) {
          return fail('get tags', e);
        }
        const key = (t: any) => `${t.Key}\u0000${t.Value}`;
        const want = new Set((tags as any[]).map(key));
        const have = new Set((got2 as any[]).map(key));
        for (const t of want) if (!have.has(t)) mismatches.push(`${x.logicalId}.tags: ${JSON.stringify(t.split('\u0000'))} missing in ListTagsForResource`);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするリソース（pass と fail で Properties が違う CodeDeploy リソース、無ければグループ -> 設定 -> アプリの順で最初）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const ids = Object.keys(rs).filter((x) => KIND_OF[rs[x]?.Type] !== undefined)
    .sort((a, b) => KINDS.indexOf(KIND_OF[rs[b].Type]) - KINDS.indexOf(KIND_OF[rs[a].Type]) || a.localeCompare(b));
  if (!ids.length) throw new MapperError('no AWS::CodeDeploy resource');
  const fr: Record<string, any> = fail?.Resources ?? {};
  const differ = ids.filter((x) => fr[x]?.Type === rs[x].Type && JSON.stringify(fr[x]?.Properties) !== JSON.stringify(rs[x].Properties));
  return [...differ, ...ids.filter((x) => !differ.includes(x))];
}

export function propsOf(template: any, id: string): Record<string, any> {
  const p = template.Resources[id]?.Properties;
  return isObj(p) ? p : {};
}

export function withProps(template: any, id: string, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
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

const TAG_FILTER_TYPES = ['KEY_ONLY', 'VALUE_ONLY', 'KEY_AND_VALUE', 'key_only'];
const HOSTS_TYPES = ['HOST_COUNT', 'FLEET_PERCENT', 'fleet_percent'];
/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  ComputePlatform: ['Server', 'Lambda', 'ECS', 'server'],
  DeploymentType: ['IN_PLACE', 'BLUE_GREEN', 'in_place'],
  DeploymentOption: ['WITH_TRAFFIC_CONTROL', 'WITHOUT_TRAFFIC_CONTROL', 'with_traffic_control'],
  ActionOnTimeout: ['CONTINUE_DEPLOYMENT', 'STOP_DEPLOYMENT', 'continue_deployment'],
  OutdatedInstancesStrategy: ['UPDATE', 'IGNORE', 'update'],
  Events: ['DEPLOYMENT_FAILURE', 'DEPLOYMENT_STOP_ON_ALARM', 'DEPLOYMENT_STOP_ON_REQUEST', 'deployment_failure'],
  TriggerEvents: ['DeploymentStart', 'DeploymentSuccess', 'DeploymentFailure', 'DeploymentStop', 'DeploymentRollback', 'DeploymentReady',
    'InstanceStart', 'InstanceSuccess', 'InstanceFailure', 'InstanceReady', 'deploymentsuccess'],
  DeploymentConfigName: ['CodeDeployDefault.OneAtATime', 'CodeDeployDefault.AllAtOnce', 'CodeDeployDefault.LambdaAllAtOnce',
    'CodeDeployDefault.LambdaCanary10Percent5Minutes', 'CodeDeployDefault.ECSAllAtOnce', 'CodeDeployDefault.Nope'],
  AutoScalingGroupProcessesToSuspend: ['Launch', 'Terminate', 'AZRebalance', 'Nope'],
};
/** 親のキーで決まる Type / Action の列挙（場所ごとに意味が違う）。 */
const TYPE_ENUMS: Record<string, unknown[]> = {
  Ec2TagFilters: TAG_FILTER_TYPES,
  OnPremisesInstanceTagFilters: TAG_FILTER_TYPES,
  Ec2TagGroup: TAG_FILTER_TYPES,
  OnPremisesTagGroup: TAG_FILTER_TYPES,
  MinimumHealthyHosts: HOSTS_TYPES,
  MinimumHealthyHostsPerZone: HOSTS_TYPES,
  TrafficRoutingConfig: ['TimeBasedCanary', 'TimeBasedLinear', 'AllAtOnce', 'ALL_AT_ONCE'],
};
const ACTION_ENUMS: Record<string, unknown[]> = {
  GreenFleetProvisioningOption: ['DISCOVER_EXISTING', 'COPY_AUTO_SCALING_GROUP', 'discover_existing'],
  TerminateBlueInstancesOnDeploymentSuccess: ['TERMINATE', 'KEEP_ALIVE', 'terminate'],
};
/** 数値の項目ごとの境界（ドキュメントの範囲の両側）。 */
const BOUNDS: Record<string, number[]> = {
  Value: [0, 1, 99, 100, 101],
  CanaryPercentage: [0, 1, 99, 100, 101],
  LinearPercentage: [0, 1, 99, 100, 101],
  CanaryInterval: [0, 1, 2880, 2881],
  LinearInterval: [0, 1, 2880, 2881],
  TerminationWaitTimeInMinutes: [0, 1, 2880, 2881],
  WaitTimeInMinutes: [0, 1, 2880, 2881],
  FirstZoneMonitorDurationInSeconds: [0, 1, 3600, 3601],
  MonitorDurationInSeconds: [0, 1, 3600, 3601],
};

function numberSamples(v: number, key: string): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, ...(BOUNDS[key] ?? [])])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number') for (const n of numberSamples(v, key)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v)) for (const n of numberSamples(Number(v), key)) yield ['number', setAt(base, at, String(n))];
    const parentKey = (at.length === 1 ? '' : [...at.slice(0, -1)].reverse().find((k) => typeof k === 'string')) as string | undefined;
    const enums = key === 'Type' && parentKey !== undefined ? TYPE_ENUMS[parentKey]
      : key === 'Action' && parentKey !== undefined ? ACTION_ENUMS[parentKey] : ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
  }
}

/** 真偽値と列挙の項目を足す（書かれていないものだけ）。 */
const ADDITIONS: [Path, unknown[]][] = [
  [['TerminationHookEnabled'], [true]],
  [['OutdatedInstancesStrategy'], ['IGNORE']],
  [['AutoRollbackConfiguration'], [{ Enabled: true, Events: ['DEPLOYMENT_FAILURE'] }, { Enabled: true }, { Enabled: false, Events: ['DEPLOYMENT_FAILURE'] }]],
  [['AlarmConfiguration'], [{ Enabled: true, Alarms: [{ Name: 'a' }] }, { Enabled: true }, { Enabled: false }]],
  [['DeploymentStyle'], [{ DeploymentType: 'BLUE_GREEN', DeploymentOption: 'WITH_TRAFFIC_CONTROL' }, { DeploymentType: 'IN_PLACE', DeploymentOption: 'WITH_TRAFFIC_CONTROL' }]],
  [['Ec2DeploymentOptions'], [{ AutoScalingGroupProcessesToSuspend: ['AZRebalance'] }]],
];

function* gAdditions(base: P): Gen {
  // デプロイグループの項目だけ（ServiceRoleArn があるもの）
  if (!('ServiceRoleArn' in base)) return;
  for (const [at, vals] of ADDITIONS) {
    if (getAt(base, at) !== undefined) continue;
    for (const v of vals) yield ['addition', setAt(base, at, v)];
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
  for (const [at] of nodes(fail)) {
    const v = getAt(fail, at);
    if (getAt(base, at) === undefined && (intrinsic(v) || Array.isArray(v) || isObj(v))) yield ['fail-diff', setAt(base, at, v)];
  }
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

const NAMES = ['a', 'a'.repeat(100), 'a'.repeat(101), 'a b', 'a.b', 'a_b-C9', 'a/b', 'CodeDeployDefault.x', 'CodeDeployDefault-x', ''];

/** 名前の文字種と長さの両側（DeploymentGroup の名前、DeploymentConfig の名前）。 */
function* gNames(base: P): Gen {
  if ('ServiceRoleArn' in base) for (const n of NAMES) yield ['name', { ...clone(base), DeploymentGroupName: n }];
  else if ('MinimumHealthyHosts' in base || 'TrafficRoutingConfig' in base || 'ZonalConfig' in base) {
    for (const n of NAMES) yield ['name', { ...clone(base), DeploymentConfigName: n }];
  }
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames, gAdditions];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const codedeploy: ApiFamily = {
  name: 'codedeploy',
  resourceTypes: [APPLICATION, DEPLOYMENT_CONFIG, DEPLOYMENT_GROUP],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-codedeploy-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-codedeploy-dg-revision-bundle-type-server': 'the fail side is the Deployment property (CreateDeployment), which the CloudFormation handler now refuses '
      + 'by itself ("Property Deployment cannot be specified.", monthly-verify 2026-11), so no API input corresponds to it',
    'pf-codedeploy-dg-revision-github-server-only': 'the fail side is the Deployment property (CreateDeployment), which the CloudFormation handler now refuses '
      + 'by itself ("Property Deployment cannot be specified.", monthly-verify 2026-11), so no API input corresponds to it',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const id of targetsOf(pass, fail)) {
      const base = clone(propsOf(pass, id));
      if (fail?.Resources?.[id]?.Type === pass.Resources[id].Type) {
        for (const [kind, p] of gFromFail(base, propsOf(fail, id))) yield [kind, withProps(pass, id, p)];
      }
      for (const g of GENERIC) for (const [kind, p] of g(base)) yield [kind, withProps(pass, id, p)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of targetsOf(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    try {
      return Object.fromEntries(targetsOf(template).map((id) => [id, propsOf(template, id)]));
    } catch (e) {
      return String((e as Error).message);
    }
  },
};
