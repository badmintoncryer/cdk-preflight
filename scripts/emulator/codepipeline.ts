/**
 * emulator-sweep の CodePipeline ファミリー（パイプライン・カスタムアクションタイプ・Webhook）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの CodePipeline リソースを API で作る:
 *   AWS::CodePipeline::CustomActionType -> CreateCustomActionType、ListActionTypes(Custom) で往復、DeleteCustomActionType
 *   AWS::CodePipeline::Pipeline         -> CreatePipeline（+ DisableInboundStageTransitions の段ごとに DisableStageTransition
 *                                          Inbound）、GetPipeline で往復、DeletePipeline
 *   AWS::CodePipeline::Webhook          -> PutWebhook、ListWebhooks で往復、DeleteWebhook
 * 作る順はカスタムアクションタイプ -> パイプライン -> Webhook（同じ種類の中は論理 ID 順）。
 * 名前（Pipeline / Webhook の Name）が無ければ CloudFormation と同じく生成する（`cdkpf-<論理 ID>-<乱数>`）。
 *
 * 前提リソース:
 *   エミュレータ 1.0.1111 の CreatePipeline はパイプラインの RoleArn のロールが在って codepipeline.amazonaws.com を
 *   信頼しているかを見る（`CodePipeline is not authorized to perform AssumeRole on role ...`、2026-12-16 に実測。
 *   codebuild.amazonaws.com だけを信頼するロールも同じ答え）。テンプレートが名指しする bench の共有フィクスチャ
 *   `cdkpf-codesuite-probe` を、bench/fixtures.template.json と同じ信頼ポリシー（codedeploy / codebuild / codepipeline）で
 *   接続ごとに 1 度だけ作る（CodeBuild ファミリーが先に codebuild だけの信頼で作っていれば信頼ポリシーを置き換える）。
 *   アーティファクトストアのバケット・KMS キー・アクションの RoleArn・Webhook の TargetPipeline は見ない（2026-12-16 に
 *   実測: どれも存在しない値で通った）ので作らない。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-codepipeline の Create*Input$ / PutWebhookInput$ スキーマ）をたどって写す。
 * CloudFormation の名前の先頭を小文字にしたものが API の名前で、違うのは RENAMES（Webhook の AuthenticationConfiguration の
 * 中身は API でも大文字始まり）だけ（CloudFormation のレジストリスキーマと SDK のモデルを突き合わせた、2026-12-16）。
 * 形が違うもの:
 *   Pipeline の Tags は CreatePipeline の tags に、ArtifactStores（{Region, ArtifactStore} のリスト）は API の
 *   Region -> ArtifactStore の対応表に、DisableInboundStageTransitions は作成後の DisableStageTransition に。
 *   Configuration（CloudFormation では JSON オブジェクト）は文字列の対応表（数値・真偽値は文字列にする）。
 *   CloudFormation にしか無い項目（CFN_ONLY: Pipeline の RestartExecutionOnUpdate、Webhook の TargetPipelineVersion）は落とす。
 *   Webhook の RegisterWithThirdParty は false なら落とし、true（RegisterWebhookWithThirdParty の別呼び出しで GitHub に
 *   登録する）は MapperError。読み取り専用の Version / Arn / Id / Url も MapperError。
 * それ以外でモデルに無い項目と、先頭が小文字の項目も MapperError。
 *
 * 参照: Ref / Fn::GetAtt / Fn::Sub / Fn::Join / Fn::Select / Fn::Split。AWS::AccountId はエミュレータのアカウント
 * （000000000000）、AWS::StackId は固定のスタック ARN（カスタムアクションタイプの Provider に使われる。呼び出しの最後に
 * 必ず消すので固定で衝突しない）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as cpSdk from '@aws-sdk/client-codepipeline';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CodePipelineClient, CreateCustomActionTypeCommand, CreatePipelineCommand, DeleteCustomActionTypeCommand, DeletePipelineCommand,
  DeleteWebhookCommand, DisableStageTransitionCommand, GetPipelineCommand, ListActionTypesCommand, ListWebhooksCommand, PutWebhookCommand,
} from '@aws-sdk/client-codepipeline';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, GetRoleCommand, IAMClient, UpdateAssumeRolePolicyCommand } from '@aws-sdk/client-iam';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const PIPELINE = 'AWS::CodePipeline::Pipeline';
export const CUSTOM_ACTION_TYPE = 'AWS::CodePipeline::CustomActionType';
export const WEBHOOK = 'AWS::CodePipeline::Webhook';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
export const STACK_ID = `arn:aws:cloudformation:${REGION}:${EMULATOR_ACCOUNT}:stack/cdkpf/0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7`;
/** bench の共有フィクスチャ（bench/fixtures.template.json の CodesuiteProbeRole）。テンプレートが ARN で名指しする。 */
export const FIXTURE_ROLE = 'cdkpf-codesuite-probe';
const FIXTURE_TRUST = JSON.stringify({
  Version: '2012-10-17',
  Statement: [{
    Effect: 'Allow',
    Principal: { Service: ['codedeploy.amazonaws.com', 'codebuild.amazonaws.com', 'codepipeline.amazonaws.com'] },
    Action: 'sts:AssumeRole',
  }],
});

/** 作る順（カスタムアクションタイプ -> パイプライン -> Webhook）。 */
type Kind = 'cat' | 'pipeline' | 'webhook';
const KINDS: readonly Kind[] = ['cat', 'pipeline', 'webhook'];
const KIND_OF: Readonly<Record<string, Kind>> = { [CUSTOM_ACTION_TYPE]: 'cat', [PIPELINE]: 'pipeline', [WEBHOOK]: 'webhook' };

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
  'AWS::StackId': STACK_ID,
};

/** 値の中の組み込み関数を解決する（擬似パラメータ、パイプラインの名前のトークン）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const ref = (id: string, attr?: string): string | undefined => {
    const t = typeof id === 'string' ? resources[id]?.Type : undefined;
    // パイプラインの Ref は名前。ほかの属性・ほかの種類の参照は写さない
    if (t === PIPELINE && attr === undefined) return nameToken(id);
    return undefined;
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
  if (keys.length === 1 && keys[0] === 'Fn::Split') {
    const s = v['Fn::Split'];
    if (!Array.isArray(s) || s.length !== 2 || typeof s[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Split`);
    const str = resolveValue(s[1], resources, `${where}.Fn::Split`);
    if (typeof str !== 'string') throw new MapperError(`${where}: Fn::Split of a non-string`);
    return str.split(s[0]);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Select') {
    const s = v['Fn::Select'];
    if (!Array.isArray(s) || s.length !== 2) throw new MapperError(`${where}: malformed Fn::Select`);
    const i = Number(resolveValue(s[0], resources, `${where}.Fn::Select[0]`));
    const list = resolveValue(s[1], resources, `${where}.Fn::Select[1]`);
    if (!Array.isArray(list) || !Number.isInteger(i) || i < 0 || i >= list.length) throw new MapperError(`${where}: Fn::Select index out of range`);
    return list[i];
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/**
 * CloudFormation の名前の先頭を小文字にしても API の名前にならない項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。
 * CloudFormation のレジストリスキーマ（aws-codepipeline-*）と SDK のモデルを突き合わせて見つけたもの（2026-12-16）。
 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  WebhookAuthConfiguration: { AllowedIPRange: 'AllowedIPRange', SecretToken: 'SecretToken' },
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
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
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

const S = (n: string) => (cpSdk as any)[`${n}$`];
/** タグのリスト（SDK はリストの構造体を名前で出さないので Tag の並びとして写す）。 */
const mapTags = (v: unknown, where: string) => {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((x, i) => toShape(x, S('Tag'), `${where}[${i}]`));
};

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** SDK のコマンドにそのまま渡す入力。 */
  readonly input: Record<string, unknown>;
  /** パイプラインの DisableInboundStageTransitions（作成後に DisableStageTransition Inbound）。 */
  readonly disabledTransitions?: { readonly stageName: string; readonly reason: string }[];
}

export interface CodePipelineApiInput {
  /** 作る順（種類の順、同じ種類の中は論理 ID 順）。 */
  readonly calls: ResourceCall[];
}

/** 読み取り専用の項目（書かれていたら写せない）。 */
const READ_ONLY: Readonly<Record<Kind, readonly string[]>> = { pipeline: ['Version', 'Arn'], cat: ['Id'], webhook: ['Id', 'Url'] };

function take(p: Record<string, any>, k: string): unknown {
  const v = p[k];
  delete p[k];
  return v;
}

function mapPipeline(p: Record<string, any>, logicalId: string): ResourceCall {
  const where = `${logicalId}.Properties`;
  // CloudFormation にしか無い項目（更新時のふるまいだけを決める）
  const restart = take(p, 'RestartExecutionOnUpdate');
  if (restart !== undefined) toShape(restart, 2, `${where}.RestartExecutionOnUpdate`);
  const tags = take(p, 'Tags');
  const stores = take(p, 'ArtifactStores');
  const transitions = take(p, 'DisableInboundStageTransitions');
  const pipeline = toShape(p, S('PipelineDeclaration'), where) as Record<string, unknown>;
  if (stores !== undefined) {
    if (!Array.isArray(stores)) throw new MapperError(`${where}.ArtifactStores: not a list`);
    const map: Record<string, unknown> = {};
    stores.forEach((x, i) => {
      const w = `${where}.ArtifactStores[${i}]`;
      if (!isObj(x)) throw new MapperError(`${w}: not an object`);
      const extra = Object.keys(x).filter((k) => k !== 'Region' && k !== 'ArtifactStore');
      if (extra.length) throw new MapperError(`unhandled fields in ${w}: ${extra.join(', ')}`);
      if (typeof x.Region !== 'string') throw new MapperError(`${w}.Region: not a string`);
      // 同じリージョンが 2 つあると API の対応表では 1 つに潰れる（CloudFormation のハンドラも同じ対応表を作る）
      if (x.Region in map) throw new MapperError(`${w}.Region: ${x.Region} given twice`);
      map[x.Region] = toShape(x.ArtifactStore, S('ArtifactStore'), `${w}.ArtifactStore`);
    });
    pipeline.artifactStores = map;
  }
  if (pipeline.name === undefined) pipeline.name = nameToken(logicalId);
  const input: Record<string, unknown> = { pipeline };
  if (tags !== undefined) input.tags = mapTags(tags, `${where}.Tags`);
  let disabledTransitions: { stageName: string; reason: string }[] | undefined;
  if (transitions !== undefined) {
    if (!Array.isArray(transitions)) throw new MapperError(`${where}.DisableInboundStageTransitions: not a list`);
    disabledTransitions = transitions.map((x, i) => {
      const w = `${where}.DisableInboundStageTransitions[${i}]`;
      if (!isObj(x)) throw new MapperError(`${w}: not an object`);
      const extra = Object.keys(x).filter((k) => k !== 'StageName' && k !== 'Reason');
      if (extra.length) throw new MapperError(`unhandled fields in ${w}: ${extra.join(', ')}`);
      if (typeof x.StageName !== 'string' || typeof x.Reason !== 'string') throw new MapperError(`${w}: StageName and Reason must be strings`);
      return { stageName: x.StageName, reason: x.Reason };
    });
  }
  return { logicalId, kind: 'pipeline', input, disabledTransitions };
}

function mapWebhook(p: Record<string, any>, logicalId: string): ResourceCall {
  const where = `${logicalId}.Properties`;
  const version = take(p, 'TargetPipelineVersion');
  if (version !== undefined) toShape(version, 1, `${where}.TargetPipelineVersion`);
  const register = take(p, 'RegisterWithThirdParty');
  if (register !== undefined && toShape(register, 2, `${where}.RegisterWithThirdParty`) === true) {
    throw new MapperError(`${where}.RegisterWithThirdParty: true needs RegisterWebhookWithThirdParty, which this family does not send`);
  }
  const tags = take(p, 'Tags');
  const webhook = toShape(p, S('WebhookDefinition'), where) as Record<string, unknown>;
  if (webhook.name === undefined) webhook.name = nameToken(logicalId);
  const input: Record<string, unknown> = { webhook };
  if (tags !== undefined) input.tags = mapTags(tags, `${where}.Tags`);
  return { logicalId, kind: 'webhook', input };
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const raw = props === undefined ? {} : props;
  if (!isObj(raw)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const ro = Object.keys(raw).filter((k) => READ_ONLY[kind].includes(k));
  if (ro.length) throw new MapperError(`unhandled fields in ${logicalId}.Properties: ${ro.join(', ')} (read-only)`);
  const p = resolveValue(raw, resources, `${logicalId}.Properties`) as Record<string, any>;
  if (kind === 'pipeline') return mapPipeline(p, logicalId);
  if (kind === 'webhook') return mapWebhook(p, logicalId);
  return { logicalId, kind, input: toShape(p, S('CreateCustomActionTypeInput'), `${logicalId}.Properties`) as Record<string, unknown> };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

export function toApiInput(template: any): CodePipelineApiInput {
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
    calls.push(mapResource(String(r.Type), r.Properties, id, resources));
  }
  if (!calls.length) throw new MapperError('no AWS::CodePipeline resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  return { calls };
}

/** 名前のトークンを実際の値に置き換える。 */
export function replaceNames<T>(v: T, names: Record<string, string>): T {
  let s = JSON.stringify(v);
  for (const [k, x] of Object.entries(names)) s = s.split(k).join(x);
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly cp: CodePipelineClient; readonly iam: IAMClient; fixture?: Promise<void> }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const cp = new CodePipelineClient(clientConfig(conn));
    localOnly(cp, host);
    const iam = new IAMClient(clientConfig(conn));
    localOnly(iam, host);
    c = { cp, iam };
    clientCache.set(conn, c);
  }
  return c;
}

/** bench の共有ロールを接続ごとに 1 度だけ作る（在れば信頼ポリシーを bench と同じに置き換える）。 */
function ensureFixtureRole(c: Clients): Promise<void> {
  if (!c.fixture) {
    c.fixture = (async () => {
      let exists = true;
      try {
        await c.iam.send(new GetRoleCommand({ RoleName: FIXTURE_ROLE }));
      } catch {
        exists = false;
      }
      if (exists) await c.iam.send(new UpdateAssumeRolePolicyCommand({ RoleName: FIXTURE_ROLE, PolicyDocument: FIXTURE_TRUST }));
      else await c.iam.send(new CreateRoleCommand({ RoleName: FIXTURE_ROLE, AssumeRolePolicyDocument: FIXTURE_TRUST }));
    })();
    c.fixture.catch(() => { c.fixture = undefined; });
  }
  return c.fixture;
}

/**
 * 往復比較用の形。タグは Get に戻らない（別の ListTagsForResource）ので比べない。Webhook の SecretToken は伏せて
 * 戻る（`****`）ので比べない。カスタムアクションタイプは ListActionTypes の形（id と actionConfigurationProperties）で比べる。
 */
export function roundTripView(kind: Kind, input: Record<string, unknown>): Record<string, unknown> {
  if (kind === 'pipeline') return clone(input.pipeline as Record<string, unknown>);
  if (kind === 'webhook') {
    const w = clone(input.webhook as Record<string, any>);
    if (isObj(w.authenticationConfiguration)) delete w.authenticationConfiguration.SecretToken;
    return w;
  }
  // ListActionTypes は configurationProperties を actionConfigurationProperties の名前で返す
  const { tags: _t, category, provider, version, configurationProperties, ...rest } = input;
  const out: Record<string, unknown> = { id: { category, owner: 'Custom', provider, version }, ...rest };
  if (configurationProperties !== undefined) out.actionConfigurationProperties = configurationProperties;
  return out;
}

async function create(c: CodePipelineClient, r: ResourceCall, input: Record<string, unknown>): Promise<void> {
  if (r.kind === 'cat') await c.send(new CreateCustomActionTypeCommand(input as any));
  else if (r.kind === 'pipeline') {
    await c.send(new CreatePipelineCommand(input as any));
  } else await c.send(new PutWebhookCommand(input as any));
}

async function describe(c: CodePipelineClient, kind: Kind, input: Record<string, any>): Promise<any> {
  if (kind === 'pipeline') return (await c.send(new GetPipelineCommand({ name: input.pipeline.name }))).pipeline ?? {};
  if (kind === 'webhook') return (await c.send(new ListWebhooksCommand({}))).webhooks?.find((w) => w.definition?.name === input.webhook.name)?.definition ?? {};
  const types = (await c.send(new ListActionTypesCommand({ actionOwnerFilter: 'Custom' }))).actionTypes ?? [];
  return types.find((t) => t.id?.category === input.category && t.id?.provider === input.provider && t.id?.version === input.version) ?? {};
}

async function remove(c: CodePipelineClient, kind: Kind, input: Record<string, any>): Promise<void> {
  if (kind === 'pipeline') await c.send(new DeletePipelineCommand({ name: input.pipeline.name }));
  else if (kind === 'webhook') await c.send(new DeleteWebhookCommand({ name: input.webhook.name }));
  else await c.send(new DeleteCustomActionTypeCommand({ category: input.category, provider: input.provider, version: input.version }));
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: CodePipelineApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.cp;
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
      const send = replaceNames(r.input, names);
      try {
        await create(c, r, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      cleanup.push(() => remove(c, r.kind, send));
      for (const t of r.disabledTransitions ?? []) {
        try {
          await c.send(new DisableStageTransitionCommand({
            pipelineName: (send.pipeline as any).name, stageName: t.stageName, transitionType: 'Inbound', reason: t.reason,
          }));
        } catch (e) {
          return reject(e, `disable transition ${r.logicalId}.${t.stageName}`);
        }
      }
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
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.kind, x.input)), canonicalJson(got), `${x.logicalId}.`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするリソース（論理 ID 順で最初の CodePipeline リソース）。 */
export function targetOf(template: any): string {
  const rs: Record<string, any> = template?.Resources ?? {};
  const id = Object.keys(rs).sort().find((x) => KIND_OF[rs[x]?.Type] !== undefined);
  if (!id) throw new MapperError('no AWS::CodePipeline resource');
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
  if (depth > 10 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 10) return [];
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
  Category: ['Source', 'Build', 'Deploy', 'Test', 'Invoke', 'Approval', 'Compute', 'Rule', 'source'],
  Owner: ['AWS', 'ThirdParty', 'Custom', 'aws'],
  PipelineType: ['V1', 'V2', 'v2'],
  ExecutionMode: ['QUEUED', 'SUPERSEDED', 'PARALLEL', 'queued'],
  Result: ['ROLLBACK', 'FAIL', 'RETRY', 'SKIP', 'rollback'],
  RetryMode: ['FAILED_ACTIONS', 'ALL_ACTIONS', 'failed_actions'],
  ProviderType: ['CodeStarSourceConnection', 'codestarsourceconnection'],
  Authentication: ['GITHUB_HMAC', 'IP', 'UNAUTHENTICATED', 'github_hmac'],
  Events: ['OPEN', 'UPDATED', 'CLOSED', 'open'],
};
/** 親のキーで決まる Type の列挙（場所ごとに意味が違う）。 */
const TYPE_ENUMS: Record<string, unknown[]> = {
  ArtifactStore: ['S3', 's3'],
  EncryptionKey: ['KMS', 'kms'],
  EnvironmentVariables: ['PLAINTEXT', 'SECRETS_MANAGER', 'plaintext'],
  ConfigurationProperties: ['String', 'Number', 'Boolean', 'string'],
  Blockers: ['Schedule', 'schedule'],
};
const PROVIDERS = ['S3', 'CodeBuild', 'Manual', 'Lambda', 'CloudFormation', 'CodeStarSourceConnection', 'ECR', 'CodeDeploy', 'ECS', 'Commands', 'NoSuch'];
/** 数値の項目ごとの境界（ドキュメントの範囲の両側）。 */
const BOUNDS: Record<string, number[]> = {
  RunOrder: [0, 1, 999, 1000],
  TimeoutInMinutes: [4, 5, 86400, 86401],
  MinimumCount: [0, 5, 6, -1],
  MaximumCount: [0, 5, 6, -1],
  Version: [1, 2],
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
      : key === 'Provider' && parentKey === 'ActionTypeId' ? PROVIDERS : ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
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

const NAMES = ['a', 'a'.repeat(100), 'a'.repeat(101), 'a b', 'a.b', 'a@b', 'a_b-C9', 'a/b', ''];

/** 名前の文字種と長さの両側（パイプライン・段・アクション・Webhook・変数）。 */
function* gNames(base: P): Gen {
  if ('Stages' in base || 'TargetPipeline' in base) for (const n of NAMES) yield ['name', { ...clone(base), Name: n }];
  for (const [at, v] of nodes(base)) {
    if (!(isObj(v) && typeof v.Name === 'string')) continue;
    const parent = [...at].reverse().find((k) => typeof k === 'string');
    if (parent !== 'Stages' && parent !== 'Actions' && parent !== 'Variables' && parent !== 'OutputArtifacts' && parent !== 'InputArtifacts') continue;
    for (const n of NAMES) if (n !== v.Name) yield ['name', setAt(base, [...at, 'Name'], n)];
  }
}

/** パイプラインの種類と実行モードを足す（書かれていない側）。 */
function* gFlags(base: P): Gen {
  if (!('Stages' in base)) return;
  if (base.PipelineType === undefined) for (const t of ['V1', 'V2']) yield ['flag', { ...clone(base), PipelineType: t }];
  if (base.ExecutionMode === undefined) for (const m of ['QUEUED', 'PARALLEL']) yield ['flag', { ...clone(base), ExecutionMode: m }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames, gFlags];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [
  {
    id: 'webhook-hmac-secret-token-generated',
    why: 'PutWebhook refuses GITHUB_HMAC without AuthenticationConfiguration.SecretToken, but the CloudFormation handler deploys it '
      + '(it fills in a token itself), so a rule may not judge the omission',
    evidence: 'api-probe 2026-12-16 us-east-1: PutWebhook GITHUB_HMAC with an empty authenticationConfiguration -> '
      + '"InvalidWebhookAuthenticationParametersException: Optional[\'authenticationConfig\' should contain only one property: \'SecretToken\']"; '
      + 'omission bench 2026-11-26 us-east-1 (pf-codepipeline-webhook-authentication-configuration): the same webhook through CloudFormation -> CREATE_COMPLETE',
    matches: (apiInput, emu) => emu.errorCode === 'InvalidWebhookAuthenticationParametersException'
      && ((apiInput as any)?.calls ?? []).some((c: any) => c?.kind === 'webhook' && c.input?.webhook?.authentication === 'GITHUB_HMAC'
        && (c.input.webhook.authenticationConfiguration?.SecretToken === undefined)),
  },
];

// ---------------------------------------------------------------- family

export const codepipeline: ApiFamily = {
  name: 'codepipeline',
  resourceTypes: [PIPELINE, CUSTOM_ACTION_TYPE, WEBHOOK],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-codepipeline-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const base = clone(propsOf(pass));
    let failProps: P | undefined;
    try { failProps = targetOf(fail) === targetOf(pass) && fail.Resources[targetOf(fail)].Type === pass.Resources[targetOf(pass)].Type ? propsOf(fail) : undefined; } catch { failProps = undefined; }
    if (failProps) for (const [kind, p] of gFromFail(base, failProps)) yield [kind, withProps(pass, p)];
    for (const g of GENERIC) for (const [kind, p] of g(base)) yield [kind, withProps(pass, p)];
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
