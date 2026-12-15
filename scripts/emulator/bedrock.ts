/**
 * emulator-sweep の Amazon Bedrock（コントロールプレーン）ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Bedrock リソースを API で作る:
 *   AWS::Bedrock::Guardrail                   -> CreateGuardrail、GetGuardrail（READY / FAILED まで待つ）
 *   AWS::Bedrock::AutomatedReasoningPolicy    -> CreateAutomatedReasoningPolicy、GetAutomatedReasoningPolicy
 *   AWS::Bedrock::ApplicationInferenceProfile -> CreateInferenceProfile、GetInferenceProfile
 *   AWS::Bedrock::IntelligentPromptRouter     -> CreatePromptRouter、GetPromptRouter
 *   AWS::Bedrock::KnowledgeBase               -> CreateKnowledgeBase（bedrock-agent）、GetKnowledgeBase（ACTIVE / FAILED まで待つ）
 *   AWS::Bedrock::DataSource                  -> CreateDataSource、GetDataSource
 *   AWS::Bedrock::Flow                        -> CreateFlow、GetFlow
 *   AWS::Bedrock::Prompt                      -> CreatePrompt、GetPrompt
 *   AWS::Bedrock::Blueprint                   -> CreateBlueprint（bedrock-data-automation）、GetBlueprint
 *   AWS::Bedrock::DataAutomationProject       -> CreateDataAutomationProject、GetDataAutomationProject（COMPLETED / FAILED まで待つ）
 * 参照の順（Ref / GetAtt / Fn::Sub / DependsOn）に作り、片付けは呼び出しの前に全部消す（wipe）。名前は書かれたまま送る
 * （エミュレータは同名のガードレールなどを ConflictException で断るので、前の呼び出しの取りこぼしを先に消す）。
 *
 * テンプレートの前提リソース:
 *   AWS::S3Vectors::VectorBucket / Index -> エミュレータの S3 Vectors に作る（CreateKnowledgeBase がインデックスを
 *     引き、埋め込みの次元とインデックスの Dimension の違いも断る。測定 2026-12-14）。ベクターバケットの名前は呼び出しごとに生成。
 *   AWS::S3::Bucket -> エミュレータの S3 に作る（名前は呼び出しごとに生成）。
 *   AWS::IAM::Role / AWS::Lambda::Function -> ARN の形だけ合わせた代役（エミュレータは引かない。測定 2026-12-14）。
 * それ以外のリソースタイプ（Agent、AgentAlias、FlowVersion、GuardrailVersion、PromptVersion、OpenSearch Serverless など）は
 * MapperError。エミュレータの Bedrock Agents（CreateAgent）はこのファミリーの対象外（rules/bedrock/ に Agent のルールが無い）。
 *
 * プロパティは SDK のモデル（Create*Request$）をたどって写す。CloudFormation の名前の先頭を小文字にしたものが API の名前で、違うのは:
 *   Guardrail: KmsKeyArn -> kmsKeyId、ContentPolicyConfig.ContentFiltersTierConfig / TopicPolicyConfig.TopicsTierConfig -> tierConfig、
 *     CrossRegionConfig.GuardrailProfileArn -> guardrailProfileIdentifier
 *   AutomatedReasoningPolicy: ForceDelete（削除時だけ）は落とす
 *   KnowledgeBase: SupplementalDataStorageConfiguration.SupplementalDataStorageLocations -> storageLocations、Tags はマップ
 *   DataSource: IntermediateStorage.S3Location.URI -> uri
 *   Flow: DefinitionString は DefinitionSubstitutions を当てて JSON として definition に（ハンドラと同じ）。DefinitionS3Location、
 *     TestAliasTags、Definition と DefinitionString の併記は MapperError（ハンドラ自身の検査で、API の入力ではない）
 *   Blueprint: Schema（オブジェクト）は JSON 文字列に。Blueprint / DataAutomationProject の KmsKeyId / KmsEncryptionContext は encryptionConfiguration に
 * それ以外の知らない項目は MapperError。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as bedrockSdk from '@aws-sdk/client-bedrock';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  BedrockClient, CreateAutomatedReasoningPolicyCommand, CreateGuardrailCommand, CreateInferenceProfileCommand, CreatePromptRouterCommand,
  DeleteAutomatedReasoningPolicyCommand, DeleteGuardrailCommand, DeleteInferenceProfileCommand, DeletePromptRouterCommand,
  GetAutomatedReasoningPolicyCommand, GetGuardrailCommand, GetInferenceProfileCommand, GetPromptRouterCommand,
  ListAutomatedReasoningPoliciesCommand, ListGuardrailsCommand, ListInferenceProfilesCommand, ListPromptRoutersCommand,
} from '@aws-sdk/client-bedrock';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as agentSdk from '@aws-sdk/client-bedrock-agent';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  BedrockAgentClient, CreateDataSourceCommand, CreateFlowCommand, CreateKnowledgeBaseCommand, CreatePromptCommand,
  DeleteDataSourceCommand, DeleteFlowCommand, DeleteKnowledgeBaseCommand, DeletePromptCommand,
  GetDataSourceCommand, GetFlowCommand, GetKnowledgeBaseCommand, GetPromptCommand,
  ListDataSourcesCommand, ListFlowsCommand, ListKnowledgeBasesCommand, ListPromptsCommand,
} from '@aws-sdk/client-bedrock-agent';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as bdaSdk from '@aws-sdk/client-bedrock-data-automation';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  BedrockDataAutomationClient, CreateBlueprintCommand, CreateDataAutomationProjectCommand, DeleteBlueprintCommand,
  DeleteDataAutomationProjectCommand, GetBlueprintCommand, GetDataAutomationProjectCommand, ListBlueprintsCommand,
  ListDataAutomationProjectsCommand,
} from '@aws-sdk/client-bedrock-data-automation';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateBucketCommand, DeleteBucketCommand, ListBucketsCommand, S3Client } from '@aws-sdk/client-s3';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateIndexCommand, CreateVectorBucketCommand, DeleteIndexCommand, DeleteVectorBucketCommand, ListIndexesCommand,
  ListVectorBucketsCommand, S3VectorsClient,
} from '@aws-sdk/client-s3vectors';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::Bedrock::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

export type Kind = 'guardrail' | 'arpolicy' | 'profile' | 'router' | 'kb' | 'datasource' | 'flow' | 'prompt' | 'blueprint' | 'project';
export type PrereqKind = 'vbucket' | 'index' | 'bucket';
/** 同じ深さのときに作る順。 */
const KINDS: readonly (Kind | PrereqKind)[] = ['bucket', 'vbucket', 'index', 'arpolicy', 'guardrail', 'profile', 'router', 'blueprint', 'project', 'kb', 'datasource', 'prompt', 'flow'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Guardrail`]: 'guardrail',
  [`${NS}AutomatedReasoningPolicy`]: 'arpolicy',
  [`${NS}ApplicationInferenceProfile`]: 'profile',
  [`${NS}IntelligentPromptRouter`]: 'router',
  [`${NS}KnowledgeBase`]: 'kb',
  [`${NS}DataSource`]: 'datasource',
  [`${NS}Flow`]: 'flow',
  [`${NS}Prompt`]: 'prompt',
  [`${NS}Blueprint`]: 'blueprint',
  [`${NS}DataAutomationProject`]: 'project',
};
const PREREQ_OF: Readonly<Record<string, PrereqKind>> = {
  'AWS::S3Vectors::VectorBucket': 'vbucket',
  'AWS::S3Vectors::Index': 'index',
  'AWS::S3::Bucket': 'bucket',
};
/** ARN の形だけの代役（エミュレータは引かない）。 */
const STANDIN_TYPES = ['AWS::IAM::Role', 'AWS::Lambda::Function'];

/** 作ったリソースの値（call で実際の値に替える）。 */
export const token = (attr: string, id: string) => `\${cdkpf:${attr}:${id}}`;
const TOKEN_RE = /\$\{cdkpf:([A-Za-z]+):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** Ref / GetAtt で返せる属性（Ref は primaryIdentifier）。 */
const ATTRS: Readonly<Record<Kind | PrereqKind, { ref: string; getAtt: readonly string[] }>> = {
  guardrail: { ref: 'GuardrailArn', getAtt: ['GuardrailArn', 'GuardrailId', 'Version'] },
  arpolicy: { ref: 'PolicyArn', getAtt: ['PolicyArn', 'PolicyId', 'Version'] },
  profile: { ref: 'InferenceProfileArn', getAtt: ['InferenceProfileArn', 'InferenceProfileId', 'InferenceProfileIdentifier'] },
  router: { ref: 'PromptRouterArn', getAtt: ['PromptRouterArn'] },
  kb: { ref: 'KnowledgeBaseId', getAtt: ['KnowledgeBaseId', 'KnowledgeBaseArn'] },
  datasource: { ref: 'Ref', getAtt: ['DataSourceId'] },
  flow: { ref: 'Arn', getAtt: ['Arn', 'Id', 'Version'] },
  prompt: { ref: 'Arn', getAtt: ['Arn', 'Id', 'Version'] },
  blueprint: { ref: 'BlueprintArn', getAtt: ['BlueprintArn', 'BlueprintStage'] },
  project: { ref: 'ProjectArn', getAtt: ['ProjectArn', 'ProjectStage'] },
  vbucket: { ref: 'VectorBucketArn', getAtt: ['VectorBucketArn', 'VectorBucketName'] },
  index: { ref: 'IndexArn', getAtt: ['IndexArn'] },
  bucket: { ref: 'BucketName', getAtt: ['Arn'] },
};

function refValue(resources: Record<string, any>, id: string, attr?: string): string | undefined {
  const t = typeof id === 'string' ? resources[id]?.Type : undefined;
  if (t === undefined) return undefined;
  if (t === 'AWS::IAM::Role') {
    if (attr === undefined) return `cdkpf-${id}`;
    return attr === 'Arn' ? `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-${id}` : undefined;
  }
  if (t === 'AWS::Lambda::Function') {
    if (attr === undefined) return `cdkpf-${id}`;
    return attr === 'Arn' ? `arn:aws:lambda:${REGION}:${EMULATOR_ACCOUNT}:function:cdkpf-${id}` : undefined;
  }
  const kind: Kind | PrereqKind | undefined = (KIND_OF[t] as Kind | undefined) ?? (PREREQ_OF[t] as PrereqKind | undefined);
  if (kind === undefined) return undefined;
  const a = ATTRS[kind];
  if (attr === undefined) return token(a.ref, id);
  if (kind === 'bucket' && attr === 'Arn') return `arn:aws:s3:::${token('BucketName', id)}`;
  return a.getAtt.includes(attr) ? token(attr, id) : undefined;
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? refValue(resources, v.Ref) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? [ga.split('.')[0], ga.split('.').slice(1).join('.')] : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? refValue(resources, id, attr) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const i = name.indexOf('.');
      const r = i < 0 ? refValue(resources, name) : refValue(resources, name.slice(0, i), name.slice(i + 1));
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

/** SDK のスキーマ参照をたどる（遅延の関数、メンバーの [型, トレイト]、名前つきの単純型をはがす）。 */
const deref = (s: any): any => {
  let x = s;
  for (;;) {
    if (typeof x === 'function') x = x();
    else if (Array.isArray(x) && x.length === 2 && (typeof x[0] === 'number' || typeof x[0] === 'function')) x = x[0];
    else if (Array.isArray(x) && x.length === 5 && x[0] === 0) x = x[4];
    else return x;
  }
};

const lowerFirst = (k: string) => k.charAt(0).toLowerCase() + k.slice(1);

/** Smithy の document（自由形式の JSON）。intrinsic が残っていたら写せない。 */
function documentValue(v: unknown, where: string): unknown {
  if (v === undefined) throw new MapperError(`${where}: undefined document`);
  return JSON.parse(JSON.stringify(v));
}

const LOWERCASE_STRUCTURES = ['ModalityRoutingConfiguration'];

/** CloudFormation の値を SDK スキーマの型に写す（名前は先頭を小文字に）。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) {
      if (!isObj(v)) throw new MapperError(`${where}: not an object`);
      const out: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v)) out[k] = toShape(x, s & ~128, `${where}.${k}`);
      return out;
    }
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
    if (s === 15) return documentValue(v, where);
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const api = lowerFirst(k);
      // CloudFormation が小文字で書く構造（ModalityRouting の jpeg / png / mp4 / mov）だけ、小文字の名前をそのまま受ける
      const lowerOk = LOWERCASE_STRUCTURES.includes(String(s[2]));
      const i = (k === lowerFirst(k) && !lowerOk) || api === 'clientToken' || api === 'clientRequestToken' ? -1 : names.indexOf(api);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[api] = toShape(x, types[i], `${where}.${k}`);
    }
    if (s[0] === 4 && Object.keys(out).length !== 1) throw new MapperError(`${where}: a union needs exactly one member, got ${Object.keys(out).join(', ') || 'none'}`);
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) out[k] = toShape(x, s[5], `${where}.${k}`);
    return out;
  }
  // Smithy の Unit（フローのノードの入出力設定など）。中身の無いオブジェクトだけ
  if (s === 'unit') {
    if (!isObj(v) || Object.keys(v).length) throw new MapperError(`${where}: must be an empty object`);
    return {};
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA: Readonly<Record<Kind, any>> = {
  guardrail: (bedrockSdk as any)['CreateGuardrailRequest$'],
  arpolicy: (bedrockSdk as any)['CreateAutomatedReasoningPolicyRequest$'],
  profile: (bedrockSdk as any)['CreateInferenceProfileRequest$'],
  router: (bedrockSdk as any)['CreatePromptRouterRequest$'],
  kb: (agentSdk as any)['CreateKnowledgeBaseRequest$'],
  datasource: (agentSdk as any)['CreateDataSourceRequest$'],
  flow: (agentSdk as any)['CreateFlowRequest$'],
  prompt: (agentSdk as any)['CreatePromptRequest$'],
  blueprint: (bdaSdk as any)['CreateBlueprintRequest$'],
  project: (bdaSdk as any)['CreateDataAutomationProjectRequest$'],
};

/** CloudFormation と API で名前の違う項目（パスの最後のキーを API の名前を大文字始まりにしたものに替える）。 */
const RENAMES: Readonly<Record<Kind, readonly [Path, string][]>> = {
  guardrail: [
    [['KmsKeyArn'], 'KmsKeyId'],
    [['ContentPolicyConfig', 'ContentFiltersTierConfig'], 'TierConfig'],
    [['TopicPolicyConfig', 'TopicsTierConfig'], 'TierConfig'],
    [['CrossRegionConfig', 'GuardrailProfileArn'], 'GuardrailProfileIdentifier'],
  ],
  arpolicy: [],
  profile: [],
  router: [],
  kb: [
    [['KnowledgeBaseConfiguration', 'VectorKnowledgeBaseConfiguration', 'SupplementalDataStorageConfiguration', 'SupplementalDataStorageLocations'], 'StorageLocations'],
    [['KnowledgeBaseConfiguration', 'VectorKnowledgeBaseConfiguration', 'SupplementalDataStorageConfiguration', 'StorageLocations', '*', 'SupplementalDataStorageLocationType'], 'Type'],
    [['KnowledgeBaseConfiguration', 'VectorKnowledgeBaseConfiguration', 'SupplementalDataStorageConfiguration', 'StorageLocations', '*', 'S3Location', 'URI'], 'Uri'],
  ],
  datasource: [[['VectorIngestionConfiguration', 'CustomTransformationConfiguration', 'IntermediateStorage', 'S3Location', 'URI'], 'Uri']],
  flow: [],
  prompt: [],
  blueprint: [],
  project: [],
};

function rename(p: Record<string, any>, at: Path, to: string): void {
  const star = at.indexOf('*');
  if (star >= 0) {
    const list = getAt(p, at.slice(0, star));
    if (Array.isArray(list)) list.forEach((x) => { if (isObj(x)) rename(x, at.slice(star + 1), to); });
    return;
  }
  const parent = getAt(p, at.slice(0, -1));
  const k = at[at.length - 1] as string;
  if (!isObj(parent) || !(k in parent)) return;
  if (to in parent) throw new MapperError(`${at.join('.')}: both ${k} and ${to} are written`);
  parent[to] = parent[k];
  delete parent[k];
}

/** DefinitionSubstitutions を ${name} に当てる（CloudFormation の Flow ハンドラと同じ。値は文字列・数・真偽）。 */
export function substitute(s: string, subs: unknown, where: string): string {
  if (subs === undefined) return s;
  if (!isObj(subs)) throw new MapperError(`${where}: DefinitionSubstitutions is not an object`);
  let out = s;
  for (const [k, x] of Object.entries(subs)) {
    if (!['string', 'number', 'boolean'].includes(typeof x)) throw new MapperError(`${where}.DefinitionSubstitutions.${k}: not a scalar`);
    out = out.split(`\${${k}}`).join(String(x));
  }
  return out;
}

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind | PrereqKind;
  readonly input: Record<string, unknown>;
  /** 先に作るもの（参照と DependsOn）。 */
  readonly deps: string[];
}

export interface BedrockApiInput {
  /** 作る順。 */
  readonly calls: ResourceCall[];
}

function tokenRefs(v: unknown): string[] {
  const out = new Set<string>();
  for (const m of JSON.stringify(v).matchAll(TOKEN_RE)) out.add(m[2]);
  return [...out];
}

function mapPrereq(kind: PrereqKind, p: Record<string, any>, where: string): Record<string, unknown> {
  const allow: Record<PrereqKind, string[]> = {
    vbucket: [],
    index: ['VectorBucketArn', 'IndexName', 'DataType', 'Dimension', 'DistanceMetric'],
    bucket: [],
  };
  const unknown = Object.keys(p).filter((k) => !allow[kind].includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  if (kind !== 'index') return {};
  for (const k of allow.index) if (p[k] === undefined) throw new MapperError(`${where}: ${k} is required`);
  const dim = typeof p.Dimension === 'number' ? p.Dimension : Number(p.Dimension);
  if (!Number.isInteger(dim)) throw new MapperError(`${where}.Dimension: not an integer`);
  return { vectorBucketArn: String(p.VectorBucketArn), indexName: String(p.IndexName), dataType: String(p.DataType), dimension: dim, distanceMetric: String(p.DistanceMetric) };
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const p0 = props === undefined ? {} : props;
  if (!isObj(p0)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const pk = PREREQ_OF[type];
  if (pk !== undefined) {
    const input = mapPrereq(pk, resolveValue(p0, resources, where) as Record<string, any>, where);
    return { logicalId, kind: pk, input, deps: tokenRefs(input) };
  }
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  // Flow の DefinitionString は intrinsic の解決より前に（文字列の中の ${...} は DefinitionSubstitutions のもの）
  const raw = clone(p0);
  if (kind === 'flow') {
    if ('DefinitionS3Location' in raw) throw new MapperError(`${where}.DefinitionS3Location: the handler reads S3, not an API input`);
    if ('TestAliasTags' in raw) throw new MapperError(`${where}.TestAliasTags: tags the test alias in a separate call`);
    if ('DefinitionString' in raw) {
      if ('Definition' in raw) throw new MapperError(`${where}: Definition and DefinitionString together (the handler's own check)`);
      const ds = resolveValue(raw.DefinitionString, resources, `${where}.DefinitionString`);
      if (typeof ds !== 'string') throw new MapperError(`${where}.DefinitionString: not a string`);
      const subs = resolveValue(raw.DefinitionSubstitutions, resources, `${where}.DefinitionSubstitutions`);
      try {
        raw.Definition = JSON.parse(substitute(ds, subs, where));
      } catch (e) {
        if (e instanceof MapperError) throw e;
        throw new MapperError(`${where}.DefinitionString: not JSON (the handler's own check)`);
      }
      delete raw.DefinitionString;
      delete raw.DefinitionSubstitutions;
    } else if ('DefinitionSubstitutions' in raw) {
      if (!('Definition' in raw)) throw new MapperError(`${where}: DefinitionSubstitutions without a definition`);
      const subs = resolveValue(raw.DefinitionSubstitutions, resources, `${where}.DefinitionSubstitutions`);
      raw.Definition = JSON.parse(substitute(JSON.stringify(resolveValue(raw.Definition, resources, `${where}.Definition`)), subs, where));
      delete raw.DefinitionSubstitutions;
    }
  }
  const p = resolveValue(raw, resources, where) as Record<string, any>;
  for (const [at, to] of RENAMES[kind]) rename(p, at, to);
  let tags: Record<string, string> | undefined;
  if (kind === 'arpolicy') delete p.ForceDelete;
  if ((kind === 'kb' || kind === 'flow' || kind === 'prompt') && Array.isArray(p.Tags)) {
    // CloudFormation の TagsMap はマップ。リストで書かれていたら写せない
    throw new MapperError(`${where}.Tags: a map is expected`);
  }
  if (kind === 'blueprint') {
    if (isObj(p.Schema)) p.Schema = JSON.stringify(p.Schema);
  }
  if (kind === 'blueprint' || kind === 'project') {
    if ('KmsKeyId' in p || 'KmsEncryptionContext' in p) {
      p.EncryptionConfiguration = { KmsKeyId: p.KmsKeyId, ...(p.KmsEncryptionContext !== undefined ? { KmsEncryptionContext: p.KmsEncryptionContext } : {}) };
      if (p.KmsKeyId === undefined) throw new MapperError(`${where}: KmsEncryptionContext without KmsKeyId`);
      delete p.KmsKeyId;
      delete p.KmsEncryptionContext;
    }
  }
  if (kind === 'flow' && isObj(p.Tags)) {
    tags = p.Tags;
    delete p.Tags;
  }
  const input = toShape(p, SCHEMA[kind], where) as Record<string, unknown>;
  if (tags) input.tags = toShape(tags, 128, `${where}.Tags`);
  return { logicalId, kind, input, deps: tokenRefs(input) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

export function toApiInput(template: any): BedrockApiInput {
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
    if (STANDIN_TYPES.includes(String(r.Type))) continue;
    const c = mapResource(String(r.Type), r.Properties, id, resources);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const known = (d: unknown) => typeof d === 'string' && (KIND_OF[resources[d]?.Type] !== undefined || PREREQ_OF[resources[d]?.Type] !== undefined);
    const deps = [...new Set([...c.deps, ...dependsOn.filter(known)])];
    calls.push({ ...c, deps });
  }
  if (!calls.some((c) => !Object.values(PREREQ_OF).includes(c.kind as PrereqKind))) throw new MapperError('no AWS::Bedrock resource');
  return { calls: topoSort(calls) };
}

function topoSort(calls: ResourceCall[]): ResourceCall[] {
  const byId = new Map(calls.map((c) => [c.logicalId, c]));
  const out: ResourceCall[] = [];
  const done = new Set<string>();
  const pending = [...calls].sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  while (pending.length) {
    const i = pending.findIndex((c) => c.deps.every((d) => done.has(d) || !byId.has(d)));
    if (i < 0) throw new MapperError(`circular references among ${pending.map((c) => c.logicalId).join(', ')}`);
    const [c] = pending.splice(i, 1);
    out.push(c);
    done.add(c.logicalId);
  }
  return out;
}

/** トークンを実際の値に置き換える。values のキーは `<attr>:<logicalId>`。 */
export function replaceTokens<T>(v: T, values: Record<string, string>): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m, attr: string, id: string) => {
    const x = values[`${attr}:${id}`];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { br: BedrockClient; ag: BedrockAgentClient; bda: BedrockDataAutomationClient; s3: S3Client; s3v: S3VectorsClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      br: new BedrockClient(clientConfig(conn)),
      ag: new BedrockAgentClient(clientConfig(conn)),
      bda: new BedrockDataAutomationClient(clientConfig(conn)),
      s3: new S3Client({ ...clientConfig(conn), forcePathStyle: true }),
      s3v: new S3VectorsClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rand = () => randomBytes(5).toString('hex');

/** 呼び出しの前に、前の呼び出しの取りこぼしを全部消す（名前の衝突と上限で偽の疑いを出さないように）。 */
async function wipe(c: Clients): Promise<void> {
  const ignore = () => undefined;
  for (const kb of (await c.ag.send(new ListKnowledgeBasesCommand({ maxResults: 100 }))).knowledgeBaseSummaries ?? []) {
    const ds = (await c.ag.send(new ListDataSourcesCommand({ knowledgeBaseId: kb.knowledgeBaseId!, maxResults: 100 })).catch(() => ({ dataSourceSummaries: [] }))).dataSourceSummaries ?? [];
    for (const d of ds) await c.ag.send(new DeleteDataSourceCommand({ knowledgeBaseId: kb.knowledgeBaseId!, dataSourceId: d.dataSourceId! })).catch(ignore);
    await c.ag.send(new DeleteKnowledgeBaseCommand({ knowledgeBaseId: kb.knowledgeBaseId! })).catch(ignore);
  }
  for (const f of (await c.ag.send(new ListFlowsCommand({ maxResults: 100 }))).flowSummaries ?? []) await c.ag.send(new DeleteFlowCommand({ flowIdentifier: f.id!, skipResourceInUseCheck: true })).catch(ignore);
  for (const p of (await c.ag.send(new ListPromptsCommand({ maxResults: 100 }))).promptSummaries ?? []) await c.ag.send(new DeletePromptCommand({ promptIdentifier: p.id! })).catch(ignore);
  for (const g of (await c.br.send(new ListGuardrailsCommand({ maxResults: 100 }))).guardrails ?? []) await c.br.send(new DeleteGuardrailCommand({ guardrailIdentifier: g.id! })).catch(ignore);
  for (const p of (await c.br.send(new ListAutomatedReasoningPoliciesCommand({ maxResults: 100 }))).automatedReasoningPolicySummaries ?? []) {
    await c.br.send(new DeleteAutomatedReasoningPolicyCommand({ policyArn: p.policyArn!, force: true })).catch(ignore);
  }
  for (const p of (await c.br.send(new ListInferenceProfilesCommand({ maxResults: 100, typeEquals: 'APPLICATION' }))).inferenceProfileSummaries ?? []) {
    await c.br.send(new DeleteInferenceProfileCommand({ inferenceProfileIdentifier: p.inferenceProfileArn! })).catch(ignore);
  }
  for (const r of (await c.br.send(new ListPromptRoutersCommand({ maxResults: 100, type: 'custom' }))).promptRouterSummaries ?? []) {
    await c.br.send(new DeletePromptRouterCommand({ promptRouterArn: r.promptRouterArn! })).catch(ignore);
  }
  for (const p of (await c.bda.send(new ListDataAutomationProjectsCommand({ maxResults: 100 }))).projects ?? []) await c.bda.send(new DeleteDataAutomationProjectCommand({ projectArn: p.projectArn! })).catch(ignore);
  for (const b of (await c.bda.send(new ListBlueprintsCommand({ maxResults: 100, resourceOwner: 'ACCOUNT' }))).blueprints ?? []) await c.bda.send(new DeleteBlueprintCommand({ blueprintArn: b.blueprintArn! })).catch(ignore);
  for (const vb of (await c.s3v.send(new ListVectorBucketsCommand({ maxResults: 100 }))).vectorBuckets ?? []) {
    for (const ix of (await c.s3v.send(new ListIndexesCommand({ vectorBucketName: vb.vectorBucketName! })).catch(() => ({ indexes: [] }))).indexes ?? []) {
      await c.s3v.send(new DeleteIndexCommand({ vectorBucketName: vb.vectorBucketName!, indexName: ix.indexName! })).catch(ignore);
    }
    await c.s3v.send(new DeleteVectorBucketCommand({ vectorBucketName: vb.vectorBucketName! })).catch(ignore);
  }
  for (const b of (await c.s3.send(new ListBucketsCommand({}))).Buckets ?? []) {
    if (b.Name?.startsWith('cdkpf-emu-')) await c.s3.send(new DeleteBucketCommand({ Bucket: b.Name })).catch(ignore);
  }
}

/** 往復比較用: 送ったが Get にそのままは出ない項目を外し、Get の応答の対応する部分を返す。 */
export function roundTripView(kind: Kind, input: Record<string, any>, got: any): [unknown, unknown] {
  const v = clone(input);
  delete v.clientToken;
  delete v.clientRequestToken;
  delete v.tags;
  switch (kind) {
    case 'kb': return [v, got?.knowledgeBase ?? {}];
    case 'datasource': { delete v.knowledgeBaseId; return [v, got?.dataSource ?? {}]; }
    case 'blueprint': {
      delete v.encryptionConfiguration;
      // スキーマは JSON として比べる
      const b = clone(got?.blueprint ?? {});
      try { v.schema = canonicalJson(JSON.parse(v.schema)); b.schema = canonicalJson(JSON.parse(b.schema)); } catch { /* 文字列のまま比べる */ }
      return [v, b];
    }
    case 'project': { delete v.encryptionConfiguration; return [v, got?.project ?? {}]; }
    case 'profile': {
      // Get はモデルの ARN を models[] で返す
      return [{ inferenceProfileName: v.inferenceProfileName, ...(v.description !== undefined ? { description: v.description } : {}) }, got ?? {}];
    }
    case 'guardrail': {
      // Get は *Policy / filters / words などの別名で返す。名前と文言だけ比べる
      return [{ name: v.name, blockedInputMessaging: v.blockedInputMessaging, blockedOutputsMessaging: v.blockedOutputsMessaging }, got ?? {}];
    }
    case 'arpolicy': return [{ name: v.name }, got ?? {}];
    case 'router': { delete v.kmsKeyId; return [{ promptRouterName: v.promptRouterName }, got ?? {}]; }
    default: return [v, got ?? {}];
  }
}

interface Created { readonly kind: Kind; readonly logicalId: string; readonly input: Record<string, any>; readonly key: Record<string, string> }

async function getOf(c: Clients, x: Created): Promise<any> {
  switch (x.kind) {
    case 'guardrail': return c.br.send(new GetGuardrailCommand({ guardrailIdentifier: x.key.id }));
    case 'arpolicy': return c.br.send(new GetAutomatedReasoningPolicyCommand({ policyArn: x.key.arn }));
    case 'profile': return c.br.send(new GetInferenceProfileCommand({ inferenceProfileIdentifier: x.key.arn }));
    case 'router': return c.br.send(new GetPromptRouterCommand({ promptRouterArn: x.key.arn }));
    case 'kb': return c.ag.send(new GetKnowledgeBaseCommand({ knowledgeBaseId: x.key.id }));
    case 'datasource': return c.ag.send(new GetDataSourceCommand({ knowledgeBaseId: x.key.kb, dataSourceId: x.key.id }));
    case 'flow': return c.ag.send(new GetFlowCommand({ flowIdentifier: x.key.id }));
    case 'prompt': return c.ag.send(new GetPromptCommand({ promptIdentifier: x.key.id }));
    case 'blueprint': return c.bda.send(new GetBlueprintCommand({ blueprintArn: x.key.arn }));
    case 'project': return c.bda.send(new GetDataAutomationProjectCommand({ projectArn: x.key.arn }));
  }
  return undefined;
}

/** 非同期に作られるものを終わりの状態まで待つ。失敗の状態なら理由の文を返す。 */
async function settle(c: Clients, kind: Kind, key: Record<string, string>): Promise<string | undefined> {
  for (let i = 0; i < 60; i++) {
    let status: string | undefined;
    let reasons: string[] = [];
    if (kind === 'kb') {
      const kb = (await c.ag.send(new GetKnowledgeBaseCommand({ knowledgeBaseId: key.id }))).knowledgeBase;
      status = kb?.status;
      reasons = kb?.failureReasons ?? [];
      if (status === 'ACTIVE') return undefined;
    } else if (kind === 'guardrail') {
      const g = await c.br.send(new GetGuardrailCommand({ guardrailIdentifier: key.id }));
      status = g.status;
      reasons = g.statusReasons ?? [];
      if (status === 'READY') return undefined;
    } else if (kind === 'project') {
      const p = (await c.bda.send(new GetDataAutomationProjectCommand({ projectArn: key.arn }))).project;
      status = p?.status;
      if (status === 'COMPLETED') return undefined;
    } else {
      return undefined;
    }
    if (status === 'FAILED') return `status FAILED: ${reasons.join('; ')}`;
    await sleep(500);
  }
  return 'did not stabilize';
}

async function create(c: Clients, r: ResourceCall, send: Record<string, any>, values: Record<string, string>): Promise<Created | undefined> {
  const set = (attr: string, v: unknown) => { if (v !== undefined && v !== null) values[`${attr}:${r.logicalId}`] = String(v); };
  switch (r.kind) {
    case 'bucket': {
      const name = `cdkpf-emu-${rand()}`;
      await c.s3.send(new CreateBucketCommand({ Bucket: name }));
      set('BucketName', name);
      return undefined;
    }
    case 'vbucket': {
      const name = `cdkpf-emu-${rand()}`;
      await c.s3v.send(new CreateVectorBucketCommand({ vectorBucketName: name }));
      set('VectorBucketName', name);
      set('VectorBucketArn', `arn:aws:s3vectors:${REGION}:${EMULATOR_ACCOUNT}:bucket/${name}`);
      return undefined;
    }
    case 'index': {
      const res = await c.s3v.send(new CreateIndexCommand(send as any));
      set('IndexArn', res.indexArn ?? `${send.vectorBucketArn}/index/${send.indexName}`);
      return undefined;
    }
    case 'guardrail': {
      const res = await c.br.send(new CreateGuardrailCommand(send as any));
      set('GuardrailArn', res.guardrailArn); set('GuardrailId', res.guardrailId); set('Version', res.version);
      return { kind: r.kind, logicalId: r.logicalId, input: send, key: { id: String(res.guardrailId) } };
    }
    case 'arpolicy': {
      const res = await c.br.send(new CreateAutomatedReasoningPolicyCommand(send as any));
      set('PolicyArn', res.policyArn); set('PolicyId', String(res.policyArn).split('/').pop()); set('Version', res.version);
      return { kind: r.kind, logicalId: r.logicalId, input: send, key: { arn: String(res.policyArn) } };
    }
    case 'profile': {
      const res = await c.br.send(new CreateInferenceProfileCommand(send as any));
      const arn = String(res.inferenceProfileArn);
      set('InferenceProfileArn', arn); set('InferenceProfileIdentifier', arn); set('InferenceProfileId', arn.split('/').pop());
      return { kind: r.kind, logicalId: r.logicalId, input: send, key: { arn } };
    }
    case 'router': {
      const res = await c.br.send(new CreatePromptRouterCommand(send as any));
      set('PromptRouterArn', res.promptRouterArn);
      return { kind: r.kind, logicalId: r.logicalId, input: send, key: { arn: String(res.promptRouterArn) } };
    }
    case 'kb': {
      const res = (await c.ag.send(new CreateKnowledgeBaseCommand(send as any))).knowledgeBase;
      set('KnowledgeBaseId', res?.knowledgeBaseId); set('KnowledgeBaseArn', res?.knowledgeBaseArn);
      return { kind: r.kind, logicalId: r.logicalId, input: send, key: { id: String(res?.knowledgeBaseId) } };
    }
    case 'datasource': {
      const res = (await c.ag.send(new CreateDataSourceCommand(send as any))).dataSource;
      set('DataSourceId', res?.dataSourceId); set('Ref', `${res?.knowledgeBaseId}|${res?.dataSourceId}`);
      return { kind: r.kind, logicalId: r.logicalId, input: send, key: { id: String(res?.dataSourceId), kb: String(res?.knowledgeBaseId) } };
    }
    case 'flow': {
      const res = await c.ag.send(new CreateFlowCommand(send as any));
      set('Arn', res.arn); set('Id', res.id); set('Version', res.version);
      return { kind: r.kind, logicalId: r.logicalId, input: send, key: { id: String(res.id) } };
    }
    case 'prompt': {
      const res = await c.ag.send(new CreatePromptCommand(send as any));
      set('Arn', res.arn); set('Id', res.id); set('Version', res.version);
      return { kind: r.kind, logicalId: r.logicalId, input: send, key: { id: String(res.id) } };
    }
    case 'blueprint': {
      const res = (await c.bda.send(new CreateBlueprintCommand(send as any))).blueprint;
      set('BlueprintArn', res?.blueprintArn); set('BlueprintStage', res?.blueprintStage);
      return { kind: r.kind, logicalId: r.logicalId, input: send, key: { arn: String(res?.blueprintArn) } };
    }
    case 'project': {
      const res = await c.bda.send(new CreateDataAutomationProjectCommand(send as any));
      set('ProjectArn', res.projectArn); set('ProjectStage', res.projectStage);
      return { kind: r.kind, logicalId: r.logicalId, input: send, key: { arn: String(res.projectArn) } };
    }
  }
  return undefined;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: BedrockApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    // 前の呼び出しの取りこぼしとの衝突は判定に使わない
    if (se.code === 'ConflictException' && /already exists/.test(se.message)) return { outcome: 'inconclusive', stage: 'conflict', errorCode: se.code, errorMessage: se.message };
    // 入れ子の S3 Vectors の Request ID は呼び出しごとに変わるので伏せる（資格判定の差分が揺れないように）
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message.replace(/Request ID: [0-9a-fA-F-]+/g, 'Request ID: <id>') };
  };
  try {
    await wipe(c);
  } catch (e) {
    return fail('wipe', e);
  }
  const values: Record<string, string> = {};
  const created: Created[] = [];
  for (const r of input.calls) {
    let send: Record<string, any>;
    try {
      send = replaceTokens(r.input, values);
    } catch (e) {
      return fail('tokens', e);
    }
    const prereq = Object.values(PREREQ_OF).includes(r.kind as PrereqKind);
    let x: Created | undefined;
    try {
      x = await create(c, r, send, values);
    } catch (e) {
      return prereq ? fail(`prerequisite ${r.kind} ${r.logicalId}`, e) : reject(e, `create ${r.kind} ${r.logicalId}`);
    }
    if (x === undefined) continue;
    let why: string | undefined;
    try {
      why = await settle(c, x.kind, x.key);
    } catch (e) {
      return fail(`wait ${x.logicalId}`, e);
    }
    if (why === 'did not stabilize') return { outcome: 'inconclusive', stage: `wait ${x.logicalId}`, errorMessage: why };
    if (why !== undefined) return { outcome: 'rejected', errorCode: 'StatusFailed', errorMessage: why };
    created.push(x);
  }
  const mismatches: string[] = [];
  for (const x of created) {
    let got: any;
    try {
      got = await getOf(c, x);
    } catch (e) {
      return fail(`get ${x.logicalId}`, e);
    }
    const [sent, back] = roundTripView(x.kind as Kind, x.input, got);
    mismatches.push(...subsetMismatches(canonicalJson(sent), canonicalJson(back), `${x.logicalId}.`));
  }
  return { outcome: 'accepted', roundTripMismatches: mismatches };
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする Bedrock リソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined);
  const differs = (x: string) => JSON.stringify(rs[x]) !== JSON.stringify(fs[x]);
  return [...ids.filter(differs), ...ids.filter((x) => !differs(x))];
}

const propsAt = (template: any, id: string): Record<string, any> => {
  const p = template?.Resources?.[id]?.Properties;
  return isObj(p) ? p : {};
};

function withProps(template: any, id: string, props: Record<string, any>): any {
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
  if (depth > 12 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 12) return [];
  const here: [Path, unknown][] = at.length ? [[at, v]] : [];
  if (intrinsic(v)) return here;
  if (Array.isArray(v)) return [...here, ...v.flatMap((x, i) => nodes(x, [...at, i], depth + 1))];
  if (isObj(v)) return [...here, ...Object.entries(v).flatMap(([k, x]) => nodes(x, [...at, k], depth + 1))];
  return here;
}

const getAt = (v: any, at: Path): any => at.reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), v);

function setAt<T>(base: T, at: Path, value: unknown): T {
  const w: any = clone(base);
  let o: any = w;
  for (let i = 0; i < at.length - 1; i++) {
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
    o = o[at[i]];
  }
  o[at[at.length - 1]] = clone(value);
  return w;
}

function deleteAt<T>(base: T, at: Path): T {
  const w: any = clone(base);
  const parent = getAt(w, at.slice(0, -1));
  const k = at[at.length - 1];
  if (Array.isArray(parent) && typeof k === 'number') parent.splice(k, 1);
  else if (isObj(parent)) delete parent[k as string];
  return w;
}

/** CloudFormation プロパティの葉の値の代表（キー名ごと）。 */
const ENUMS: Record<string, unknown[]> = {
  InputStrength: ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'high'],
  OutputStrength: ['NONE', 'LOW', 'MEDIUM', 'HIGH'],
  ChunkingStrategy: ['FIXED_SIZE', 'NONE', 'HIERARCHICAL', 'SEMANTIC'],
  ParsingStrategy: ['BEDROCK_FOUNDATION_MODEL', 'BEDROCK_DATA_AUTOMATION'],
  TierName: ['CLASSIC', 'STANDARD'],
  EmbeddingDataType: ['FLOAT32', 'BINARY'],
  TemplateType: ['TEXT', 'CHAT'],
  ProjectType: ['ASYNC', 'SYNC'],
  State: ['ENABLED', 'DISABLED'],
  Action: ['BLOCK', 'ANONYMIZE', 'NONE'],
  InputAction: ['BLOCK', 'ANONYMIZE', 'NONE'],
  OutputAction: ['BLOCK', 'ANONYMIZE', 'NONE'],
  Dimensions: [256, 512, 1024, 1536, 1000],
  Dimension: [256, 512, 1024, 1536],
  Threshold: [0, 0.5, 0.99, 1],
  ResponseQualityDifference: [0, 0.25, 0.5, 1],
  MaxTokens: [20, 300, 8192, 8193],
  OverlapPercentage: [1, 20, 99, 100],
  OverlapTokens: [1, 60, 300, 1500],
  BreakpointPercentileThreshold: [50, 95, 99, 100],
  BufferSize: [0, 1],
  Version: ['1.0', '2.0'],
};

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
    if (typeof v === 'number' && !enums) for (const n of [0, v + 1, v * 2]) if (n !== v) yield ['boundary', setAt(base, at, n)];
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

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const bedrock: ApiFamily = {
  name: 'bedrock',
  resourceTypes: [...Object.keys(KIND_OF), ...Object.keys(PREREQ_OF), ...STANDIN_TYPES],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-bedrock-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-bedrock-flow-definition-string-json': 'the CloudFormation handler parses DefinitionString itself; a string that is not JSON never reaches CreateFlow',
    'pf-bedrock-flow-definition-source': 'the CloudFormation handler checks that exactly one of Definition, DefinitionString and DefinitionS3Location is written; CreateFlow takes only definition',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = targetsOf(pass, fail);
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (ft && ft.Type === pass.Resources[id].Type) for (const [kind, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gValues, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of targetsOf(template)) {
      const props = propsAt(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
