/**
 * emulator-sweep の Amazon Bedrock AgentCore コントロールプレーン ファミリー（bedrock-agentcore-control API）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの AWS::BedrockAgentCore::* を API で作る:
 *   Runtime -> CreateAgentRuntime、RuntimeEndpoint -> CreateAgentRuntimeEndpoint、Memory -> CreateMemory、
 *   Gateway -> CreateGateway、GatewayTarget -> CreateGatewayTarget、GatewayRule -> CreateGatewayRule、
 *   GatewayRateLimit -> CreateGatewayRateLimit、CapacityProvider -> CreateCapacityProvider、
 *   OAuth2CredentialProvider -> CreateOauth2CredentialProvider、ApiKeyCredentialProvider -> CreateApiKeyCredentialProvider、
 *   BrowserCustom -> CreateBrowser、BrowserProfile -> CreateBrowserProfile、CodeInterpreterCustom -> CreateCodeInterpreter、
 *   ConfigurationBundle -> CreateConfigurationBundle、Dataset -> CreateDataset、Evaluator -> CreateEvaluator、
 *   OnlineEvaluationConfig -> CreateOnlineEvaluationConfig、Harness -> CreateHarness、HarnessEndpoint -> CreateHarnessEndpoint、
 *   PolicyEngine -> CreatePolicyEngine、Policy -> CreatePolicy、ResourcePolicy -> PutResourcePolicy、
 *   WorkloadIdentity -> CreateWorkloadIdentity
 * 参照の順（Ref / GetAtt / Fn::Sub / DependsOn）に作り、状態が *ING を抜けるまで Get で待つ（FAILED は拒否）。
 * 読み戻しは同じ Get、片付けは逆順に Delete（消えるまで待つ）。
 *   PaymentManager -> CreatePaymentManager、PaymentCredentialProvider -> CreatePaymentCredentialProvider
 * エミュレータ 1.0.1111 が NotImplemented と答える PaymentConnector（aws/aws-emulator#446）は UNIMPLEMENTED に書き、マッパーエラーにする。
 * ルールの無い ConsentPortal はマップしない（マッパーエラー）。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-bedrock-agentcore-control の Create*Request$）をたどって写す。CloudFormation の名前の
 * 先頭を小文字にしたものが API の名前で、違うのは Tags（Key/Value のリストのものがある。API はマップ）、OnlineEvaluationConfig の
 * ExecutionStatus（API は enableOnCreate の真偽値）、ResourcePolicy の Policy（オブジェクトなら JSON 文字列に）だけ。
 * それ以外の知らない項目（Gateway の WafConfiguration、BrowserCustom の RecordingConfig など API の名前が違うもの、読み取り専用の
 * RecordExpiryDurationDays）はマッパーエラー。
 *
 * 前提リソース: AWS::IAM::Role はエミュレータの IAM に作る（CreateAgentRuntime は同じアカウントのロールを引き、信頼ポリシーを見る。
 * 名前は呼び出しごとに生成）。AWS::Lambda::Function もエミュレータに作る（CreateGatewayTarget は関数を引く。名前はテンプレートの
 * FunctionName のまま、無ければ生成。コードと実行ロールは共有の最小のもの）。AWS::SecretsManager::Secret も作る
 * （CreateApiKeyCredentialProvider の EXTERNAL はシークレットを引く。名前は生成）。AWS::Logs::LogGroup も作る。
 * ECR・KMS・S3・EFS は形だけ合わせた代役（エミュレータの AgentCore は引かない）。それ以外の型（CustomResource など）はマッパーエラー。
 *
 * エミュレータ 1.0.1111 は応答の時刻の形が SDK のモデルと合わないので、逆シリアライズの前に時刻の項目を落とす（dropTimes）。
 * 呼び出しの前には接続ごとに 1 度、前のプロセスの取りこぼしを消す（wipe）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as acSdk from '@aws-sdk/client-bedrock-agentcore-control';
// eslint-disable-next-line import/no-extraneous-dependencies
import { BedrockAgentCoreControlClient } from '@aws-sdk/client-bedrock-agentcore-control';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateLogGroupCommand, CloudWatchLogsClient, DeleteLogGroupCommand } from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AttachRolePolicyCommand, CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, DetachRolePolicyCommand, IAMClient, PutRolePolicyCommand,
} from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateFunctionCommand, DeleteFunctionCommand, GetFunctionConfigurationCommand, LambdaClient } from '@aws-sdk/client-lambda';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateSecretCommand, DeleteSecretCommand, SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- constants

const NS = 'AWS::BedrockAgentCore::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const lowerFirst = (k: string) => k.charAt(0).toLowerCase() + k.slice(1);

/** AgentCore の 1 つの型の写し方。 */
interface Spec {
  /** SDK の操作名（Create / Put）。 */
  readonly op: string;
  /** SDK の入力スキーマの名前。 */
  readonly input: string;
  /** CloudFormation の primaryIdentifier（Ref は `|` でつなぐ）。 */
  readonly ref: readonly string[];
  /** GetAtt で読める属性 -> 作成の応答（と Get）での名前。書いていない属性は先頭を小文字にした名前。 */
  readonly attrs: Readonly<Record<string, string>>;
  /** Create の応答をくるむ名前（CreateMemory の memory など）。 */
  readonly wrap?: string;
  /** Get / Delete の入力（属性と送った入力から）。 */
  readonly id: (a: Record<string, string>, sent: Record<string, any>) => Record<string, string>;
  readonly get: string;
  readonly del: string;
  /** Get の応答をくるむ名前。 */
  readonly getWrap?: string;
}

const same = (...names: string[]): Record<string, string> => Object.fromEntries(names.map((n) => [n, lowerFirst(n)]));

export const SPECS: Readonly<Record<string, Spec>> = {
  Runtime: {
    op: 'CreateAgentRuntime', input: 'CreateAgentRuntimeRequest', ref: ['AgentRuntimeId'],
    attrs: same('AgentRuntimeId', 'AgentRuntimeArn', 'AgentRuntimeVersion', 'Status', 'WorkloadIdentityDetails'),
    id: (a) => ({ agentRuntimeId: a.AgentRuntimeId }), get: 'GetAgentRuntime', del: 'DeleteAgentRuntime',
  },
  RuntimeEndpoint: {
    op: 'CreateAgentRuntimeEndpoint', input: 'CreateAgentRuntimeEndpointRequest', ref: ['AgentRuntimeEndpointArn'],
    attrs: { ...same('AgentRuntimeEndpointArn', 'AgentRuntimeArn', 'Status', 'TargetVersion'), Id: 'id' },
    id: (_a, s) => ({ agentRuntimeId: s.agentRuntimeId, endpointName: s.name }), get: 'GetAgentRuntimeEndpoint', del: 'DeleteAgentRuntimeEndpoint',
  },
  Memory: {
    op: 'CreateMemory', input: 'CreateMemoryInput', ref: ['MemoryArn'], wrap: 'memory', getWrap: 'memory',
    attrs: { MemoryArn: 'arn', MemoryId: 'id', Status: 'status' },
    id: (a) => ({ memoryId: a.MemoryId }), get: 'GetMemory', del: 'DeleteMemory',
  },
  Gateway: {
    op: 'CreateGateway', input: 'CreateGatewayRequest', ref: ['GatewayIdentifier'],
    attrs: { GatewayIdentifier: 'gatewayId', ...same('GatewayArn', 'GatewayUrl', 'Status', 'WorkloadIdentityDetails') },
    id: (a) => ({ gatewayIdentifier: a.GatewayIdentifier }), get: 'GetGateway', del: 'DeleteGateway',
  },
  GatewayTarget: {
    op: 'CreateGatewayTarget', input: 'CreateGatewayTargetRequest', ref: ['GatewayIdentifier', 'TargetId'],
    attrs: { GatewayIdentifier: 'gatewayIdentifier', ...same('TargetId', 'GatewayArn', 'Status') },
    id: (a) => ({ gatewayIdentifier: a.GatewayIdentifier, targetId: a.TargetId }), get: 'GetGatewayTarget', del: 'DeleteGatewayTarget',
  },
  GatewayRule: {
    op: 'CreateGatewayRule', input: 'CreateGatewayRuleRequest', ref: ['GatewayIdentifier', 'RuleId'],
    attrs: { GatewayIdentifier: 'gatewayIdentifier', ...same('RuleId', 'GatewayArn', 'Status') },
    id: (a) => ({ gatewayIdentifier: a.GatewayIdentifier, ruleId: a.RuleId }), get: 'GetGatewayRule', del: 'DeleteGatewayRule',
  },
  GatewayRateLimit: {
    op: 'CreateGatewayRateLimit', input: 'CreateGatewayRateLimitRequest', ref: ['GatewayIdentifier', 'RateLimitId'],
    attrs: same('GatewayIdentifier', 'RateLimitId', 'Status'),
    id: (a) => ({ gatewayIdentifier: a.GatewayIdentifier, rateLimitId: a.RateLimitId }), get: 'GetGatewayRateLimit', del: 'DeleteGatewayRateLimit',
  },
  CapacityProvider: {
    op: 'CreateCapacityProvider', input: 'CreateCapacityProviderInput', ref: ['Arn'],
    attrs: { Arn: 'capacityProviderArn', ...same('CapacityProviderId', 'Status') },
    id: (a) => ({ capacityProviderId: a.CapacityProviderId }), get: 'GetCapacityProvider', del: 'DeleteCapacityProvider',
  },
  OAuth2CredentialProvider: {
    op: 'CreateOauth2CredentialProvider', input: 'CreateOauth2CredentialProviderRequest', ref: ['CredentialProviderArn'],
    attrs: { ...same('CredentialProviderArn', 'CallbackUrl', 'Status', 'ClientSecretJsonKey', 'ClientSecretSource'), ClientSecretArn: 'clientSecretArn.secretArn' },
    id: (_a, s) => ({ name: s.name }), get: 'GetOauth2CredentialProvider', del: 'DeleteOauth2CredentialProvider',
  },
  ApiKeyCredentialProvider: {
    op: 'CreateApiKeyCredentialProvider', input: 'CreateApiKeyCredentialProviderRequest', ref: ['CredentialProviderArn'],
    attrs: { ...same('CredentialProviderArn', 'ApiKeySecretJsonKey'), ApiKeySecretArn: 'apiKeySecretArn.secretArn' },
    id: (_a, s) => ({ name: s.name }), get: 'GetApiKeyCredentialProvider', del: 'DeleteApiKeyCredentialProvider',
  },
  BrowserCustom: {
    op: 'CreateBrowser', input: 'CreateBrowserRequest', ref: ['BrowserId'],
    attrs: same('BrowserId', 'BrowserArn', 'Status'),
    id: (a) => ({ browserId: a.BrowserId }), get: 'GetBrowser', del: 'DeleteBrowser',
  },
  BrowserProfile: {
    op: 'CreateBrowserProfile', input: 'CreateBrowserProfileRequest', ref: ['ProfileId'],
    attrs: same('ProfileId', 'ProfileArn', 'Status'),
    id: (a) => ({ profileId: a.ProfileId }), get: 'GetBrowserProfile', del: 'DeleteBrowserProfile',
  },
  CodeInterpreterCustom: {
    op: 'CreateCodeInterpreter', input: 'CreateCodeInterpreterRequest', ref: ['CodeInterpreterId'],
    attrs: same('CodeInterpreterId', 'CodeInterpreterArn', 'Status'),
    id: (a) => ({ codeInterpreterId: a.CodeInterpreterId }), get: 'GetCodeInterpreter', del: 'DeleteCodeInterpreter',
  },
  ConfigurationBundle: {
    op: 'CreateConfigurationBundle', input: 'CreateConfigurationBundleRequest', ref: ['BundleArn'],
    attrs: same('BundleArn', 'BundleId', 'VersionId'),
    id: (a) => ({ bundleId: a.BundleId }), get: 'GetConfigurationBundle', del: 'DeleteConfigurationBundle',
  },
  Dataset: {
    op: 'CreateDataset', input: 'CreateDatasetRequest', ref: ['DatasetArn'],
    attrs: same('DatasetArn', 'DatasetId', 'Status'),
    id: (a) => ({ datasetId: a.DatasetId }), get: 'GetDataset', del: 'DeleteDataset',
  },
  Evaluator: {
    op: 'CreateEvaluator', input: 'CreateEvaluatorRequest', ref: ['EvaluatorArn'],
    attrs: same('EvaluatorArn', 'EvaluatorId', 'Status'),
    id: (a) => ({ evaluatorId: a.EvaluatorId }), get: 'GetEvaluator', del: 'DeleteEvaluator',
  },
  OnlineEvaluationConfig: {
    op: 'CreateOnlineEvaluationConfig', input: 'CreateOnlineEvaluationConfigRequest', ref: ['OnlineEvaluationConfigArn'],
    attrs: same('OnlineEvaluationConfigArn', 'OnlineEvaluationConfigId', 'Status'),
    id: (a) => ({ onlineEvaluationConfigId: a.OnlineEvaluationConfigId }), get: 'GetOnlineEvaluationConfig', del: 'DeleteOnlineEvaluationConfig',
  },
  Harness: {
    op: 'CreateHarness', input: 'CreateHarnessRequest', ref: ['Arn'], wrap: 'harness', getWrap: 'harness',
    attrs: { Arn: 'arn', HarnessId: 'harnessId', Status: 'status', Version: 'harnessVersion' },
    id: (a) => ({ harnessId: a.HarnessId }), get: 'GetHarness', del: 'DeleteHarness',
  },
  HarnessEndpoint: {
    op: 'CreateHarnessEndpoint', input: 'CreateHarnessEndpointRequest', ref: ['Arn'], wrap: 'endpoint', getWrap: 'endpoint',
    attrs: { Arn: 'arn', Status: 'status', HarnessName: 'harnessName', LiveVersion: 'liveVersion' },
    id: (_a, s) => ({ harnessId: s.harnessId, endpointName: s.endpointName }), get: 'GetHarnessEndpoint', del: 'DeleteHarnessEndpoint',
  },
  PolicyEngine: {
    op: 'CreatePolicyEngine', input: 'CreatePolicyEngineRequest', ref: ['PolicyEngineArn'],
    attrs: same('PolicyEngineArn', 'PolicyEngineId', 'Status'),
    id: (a) => ({ policyEngineId: a.PolicyEngineId }), get: 'GetPolicyEngine', del: 'DeletePolicyEngine',
  },
  Policy: {
    op: 'CreatePolicy', input: 'CreatePolicyRequest', ref: ['PolicyArn'],
    attrs: same('PolicyArn', 'PolicyId', 'Status'),
    id: (a, s) => ({ policyEngineId: s.policyEngineId, policyId: a.PolicyId }), get: 'GetPolicy', del: 'DeletePolicy',
  },
  ResourcePolicy: {
    op: 'PutResourcePolicy', input: 'PutResourcePolicyRequest', ref: ['ResourceArn'],
    attrs: { ResourceArn: 'resourceArn' },
    id: (_a, s) => ({ resourceArn: s.resourceArn }), get: 'GetResourcePolicy', del: 'DeleteResourcePolicy',
  },
  PaymentManager: {
    op: 'CreatePaymentManager', input: 'CreatePaymentManagerRequest', ref: ['PaymentManagerArn'],
    attrs: same('PaymentManagerArn', 'PaymentManagerId', 'Status'),
    id: (a) => ({ paymentManagerId: a.PaymentManagerId }), get: 'GetPaymentManager', del: 'DeletePaymentManager',
  },
  PaymentCredentialProvider: {
    op: 'CreatePaymentCredentialProvider', input: 'CreatePaymentCredentialProviderRequest', ref: ['CredentialProviderArn'],
    attrs: same('CredentialProviderArn'),
    id: (_a, s) => ({ name: s.name }), get: 'GetPaymentCredentialProvider', del: 'DeletePaymentCredentialProvider',
  },
  WorkloadIdentity: {
    op: 'CreateWorkloadIdentity', input: 'CreateWorkloadIdentityRequest', ref: ['Name'],
    attrs: { Name: 'name', WorkloadIdentityArn: 'workloadIdentityArn' },
    id: (_a, s) => ({ name: s.name }), get: 'GetWorkloadIdentity', del: 'DeleteWorkloadIdentity',
  },
};

/** エミュレータ 1.0.1111 が NotImplemented（501）と答える型（aws/aws-emulator#446）。 */
export const UNIMPLEMENTED: Readonly<Record<string, string>> = {
  PaymentConnector: 'CreatePaymentConnector',
};

/** 前提リソース（AgentCore の外）。 */
const ROLE = 'AWS::IAM::Role';
const FN = 'AWS::Lambda::Function';
const LOG_GROUP = 'AWS::Logs::LogGroup';
const SECRET = 'AWS::SecretsManager::Secret';
/** 形だけの代役（エミュレータの AgentCore は引かない）: 型 -> Ref と属性の値。 */
const STAND_INS: Readonly<Record<string, (id: string, p: Record<string, any>) => Record<string, string>>> = {
  'AWS::ECR::Repository': (id, p) => {
    const name = typeof p.RepositoryName === 'string' ? p.RepositoryName : `cdkpf-${id.toLowerCase()}`;
    return {
      '': name, 'Arn': `arn:aws:ecr:${REGION}:${EMULATOR_ACCOUNT}:repository/${name}`,
      'RepositoryUri': `${EMULATOR_ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/${name}`,
    };
  },
  'AWS::ECR::PullThroughCacheRule': (_id, p) => ({ '': String(p.EcrRepositoryPrefix ?? 'ptc') }),
  'AWS::KMS::Key': () => {
    const k = '1234abcd-12ab-34cd-56ef-1234567890ab';
    return { '': k, 'KeyId': k, 'Arn': `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/${k}` };
  },
  'AWS::S3::Bucket': (id, p) => {
    const name = typeof p.BucketName === 'string' ? p.BucketName : `cdkpf-${id.toLowerCase()}-bucket`;
    return { '': name, 'Arn': `arn:aws:s3:::${name}` };
  },
  'AWS::EFS::FileSystem': () => ({ '': 'fs-0123456789abcdef0', 'FileSystemId': 'fs-0123456789abcdef0', 'Arn': `arn:aws:elasticfilesystem:${REGION}:${EMULATOR_ACCOUNT}:file-system/fs-0123456789abcdef0` }),
  'AWS::EFS::AccessPoint': () => ({
    '': 'fsap-0123456789abcdef0', 'AccessPointId': 'fsap-0123456789abcdef0',
    'Arn': `arn:aws:elasticfilesystem:${REGION}:${EMULATOR_ACCOUNT}:access-point/fsap-0123456789abcdef0`,
  }),
  'AWS::EFS::MountTarget': () => ({ '': 'fsmt-0123456789abcdef0' }),
};

export const kindOf = (type: unknown): string | undefined => {
  if (typeof type !== 'string' || !type.startsWith(NS)) return undefined;
  const k = type.slice(NS.length);
  return SPECS[k] !== undefined ? k : undefined;
};

/** 作ったリソースの値（call で実際の値に替える）。attr '' は Ref。 */
export const attToken = (id: string, attr: string) => `\${cdkpf:att:${id}:${attr}}`;
const TOKEN_RE = /\$\{cdkpf:att:([^:}]+):([^}]*)\}/g;

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** Ref / GetAtt の値（トークンか、代役ならその場の値）。 */
function refValue(resources: Record<string, any>, id: string, attr = ''): string | undefined {
  const r = resources[id];
  if (!isObj(r)) return undefined;
  const type = String(r.Type);
  const kind = kindOf(type);
  if (kind !== undefined) {
    const spec = SPECS[kind];
    if (attr === '') return spec.ref.map((x) => attToken(id, x)).join('|');
    return spec.attrs[attr] !== undefined ? attToken(id, attr) : undefined;
  }
  if (type === ROLE) return attr === '' || attr === 'Arn' || attr === 'RoleId' ? attToken(id, attr) : undefined;
  if (type === FN) return attr === '' || attr === 'Arn' ? attToken(id, attr) : undefined;
  if (type === LOG_GROUP) return attr === '' || attr === 'Arn' ? attToken(id, attr) : undefined;
  if (type === SECRET) return attr === '' || attr === 'Id' ? attToken(id, attr) : undefined;
  const si = STAND_INS[type];
  if (si) return si(id, isObj(r.Properties) ? r.Properties : {})[attr];
  return undefined;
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
    const r = typeof id === 'string' && typeof attr === 'string' && attr !== '' ? refValue(resources, id, attr) : undefined;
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

/** SDK のスキーマ参照をたどる（遅延の関数、メンバーの [型, トレイト]、名前つきの単純型 [0, ns, name, traits, 型]）。 */
const deref = (s: any): any => {
  let x = s;
  for (;;) {
    if (typeof x === 'function') x = x();
    else if (Array.isArray(x) && x.length === 2 && (typeof x[0] === 'number' || typeof x[0] === 'function' || Array.isArray(x[0]))) x = x[0];
    else if (Array.isArray(x) && x.length === 5 && x[0] === 0) x = x[4];
    else return x;
  }
};

/** CloudFormation の Tags（Key/Value のリストかマップ）を API のマップに。 */
export function tagMap(v: unknown, where: string): Record<string, string> {
  if (isObj(v)) {
    const out: Record<string, string> = {};
    for (const [k, x] of Object.entries(v)) {
      if (typeof x !== 'string') throw new MapperError(`${where}.${k}: not a string`);
      out[k] = x;
    }
    return out;
  }
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list or map`);
  const out: Record<string, string> = {};
  v.forEach((t, i) => {
    if (!isObj(t) || Object.keys(t).some((k) => k !== 'Key' && k !== 'Value')) throw new MapperError(`${where}[${i}]: not a Key/Value tag`);
    if (typeof t.Key !== 'string' || typeof t.Value !== 'string') throw new MapperError(`${where}[${i}]: Key and Value must be strings`);
    out[t.Key] = t.Value;
  });
  return out;
}

function scalar(v: unknown, s: number, where: string): unknown {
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
  // Smithy の document: 自由な JSON をそのまま
  if (s === 15) return clone(v);
  throw new MapperError(`${where}: unsupported schema type ${s}`);
}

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
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s & ~128, `${where}.${k}`)]));
    }
    return scalar(v, s, where);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const api = lowerFirst(k);
      const i = k === lowerFirst(k) || api === 'clientToken' ? -1 : names.indexOf(api);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[api] = toShape(x, types[i], `${where}.${k}`);
    }
    // union の「メンバーちょうど 1 つ」は API（とエミュレータ）が判定するので、0 個や 2 個もそのまま送る
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s[5], `${where}.${k}`)]));
  }
  if (s === 'unit') {
    if (!isObj(v) || Object.keys(v).length) throw new MapperError(`${where}: must be an empty object`);
    return {};
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

// ---------------------------------------------------------------- mapper

export type Prereq = 'role' | 'function' | 'logGroup' | 'secret';

export interface ResourceCall {
  readonly logicalId: string;
  /** AgentCore の型（SPECS のキー）か前提リソース。 */
  readonly kind: string;
  readonly input: Record<string, unknown>;
  /** 先に作るもの（参照と DependsOn）。 */
  readonly deps: string[];
}

export interface AgentCoreApiInput {
  /** 作る順。 */
  readonly calls: ResourceCall[];
}

function tokenRefs(v: unknown): string[] {
  const out = new Set<string>();
  for (const m of JSON.stringify(v).matchAll(TOKEN_RE)) out.add(m[1]);
  return [...out];
}

const policyDoc = (v: unknown, where: string): string => {
  if (typeof v === 'string') return v;
  if (isObj(v)) return JSON.stringify(v);
  throw new MapperError(`${where}: not a policy document`);
};

/** AgentCore の 1 リソースを API 入力に。 */
export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const short = type.startsWith(NS) ? type.slice(NS.length) : '';
  if (UNIMPLEMENTED[short] !== undefined) throw new MapperError(`${logicalId}: ${type} (${UNIMPLEMENTED[short]}) is not implemented by emulator 1.0.1111`);
  const kind = kindOf(type);
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p0 = props === undefined ? {} : props;
  if (!isObj(p0)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const p = resolveValue(p0, resources, where) as Record<string, any>;
  let tags: Record<string, string> | undefined;
  if ('Tags' in p) {
    tags = tagMap(p.Tags, `${where}.Tags`);
    delete p.Tags;
  }
  let enableOnCreate: boolean | undefined;
  if (kind === 'OnlineEvaluationConfig' && !('ExecutionStatus' in p)) {
    // API は enableOnCreate を必須にする。ExecutionStatus を書かないテンプレートは既定の ENABLED として送る（仮定。実機では未確認）
    enableOnCreate = true;
  } else if (kind === 'OnlineEvaluationConfig') {
    // CloudFormation の ExecutionStatus（ENABLED / DISABLED）は API では enableOnCreate の真偽値
    if (p.ExecutionStatus !== 'ENABLED' && p.ExecutionStatus !== 'DISABLED') throw new MapperError(`${where}.ExecutionStatus: ${JSON.stringify(p.ExecutionStatus)} is not mapped`);
    if ('EnableOnCreate' in p) throw new MapperError(`${where}: ExecutionStatus and EnableOnCreate together`);
    enableOnCreate = p.ExecutionStatus === 'ENABLED';
    delete p.ExecutionStatus;
  }
  if (kind === 'ResourcePolicy' && 'Policy' in p) p.Policy = policyDoc(p.Policy, `${where}.Policy`);
  const input = toShape(p, (acSdk as any)[`${SPECS[kind].input}$`], where) as Record<string, unknown>;
  if (tags) input.tags = tags;
  if (enableOnCreate !== undefined) input.enableOnCreate = enableOnCreate;
  return { logicalId, kind, input, deps: tokenRefs(input) };
}

/** 前提リソース（IAM ロール・Lambda 関数・ロググループ）の写し。使うのは作るのに要る項目だけ。 */
function mapPrereq(type: string, props: unknown, logicalId: string, resources: Record<string, any>): ResourceCall | undefined {
  const p = isObj(props) ? resolveValue(props, resources, `${logicalId}.Properties`) as Record<string, any> : {};
  const where = `${logicalId}.Properties`;
  if (type === ROLE) {
    if (!isObj(p.AssumeRolePolicyDocument) && typeof p.AssumeRolePolicyDocument !== 'string') throw new MapperError(`${where}.AssumeRolePolicyDocument: missing`);
    const policies = Array.isArray(p.Policies) ? p.Policies.map((x: any, i: number) => {
      if (!isObj(x) || typeof x.PolicyName !== 'string') throw new MapperError(`${where}.Policies[${i}]: malformed`);
      return { name: x.PolicyName, doc: policyDoc(x.PolicyDocument, `${where}.Policies[${i}].PolicyDocument`) };
    }) : [];
    const managed = Array.isArray(p.ManagedPolicyArns) ? p.ManagedPolicyArns.map(String) : [];
    const input = { trust: policyDoc(p.AssumeRolePolicyDocument, `${where}.AssumeRolePolicyDocument`), policies, managed };
    return { logicalId, kind: 'role', input, deps: [] };
  }
  if (type === FN) {
    const name = typeof p.FunctionName === 'string' ? p.FunctionName : undefined;
    return { logicalId, kind: 'function', input: name === undefined ? {} : { name }, deps: [] };
  }
  if (type === LOG_GROUP) {
    const name = typeof p.LogGroupName === 'string' ? p.LogGroupName : undefined;
    return { logicalId, kind: 'logGroup', input: name === undefined ? {} : { name }, deps: [] };
  }
  if (type === SECRET) {
    // 名前は呼び出しごとに生成する（消したシークレットの名前は復旧期間のあいだ使えない）。値は書かれたまま
    if (p.GenerateSecretString !== undefined) return { logicalId, kind: 'secret', input: { value: '{"api_key":"generated"}' }, deps: [] };
    return { logicalId, kind: 'secret', input: typeof p.SecretString === 'string' ? { value: p.SecretString } : {}, deps: [] };
  }
  if (STAND_INS[type] !== undefined) return undefined;
  throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];
const PREREQ_ORDER = ['role', 'function', 'logGroup', 'secret'];
const KIND_ORDER = [...PREREQ_ORDER, ...Object.keys(SPECS)];

export function toApiInput(template: any): AgentCoreApiInput {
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
    const type = String(r.Type);
    const c = type.startsWith(NS) ? mapResource(type, r.Properties, id, resources) : mapPrereq(type, r.Properties, id, resources);
    if (c === undefined) continue;
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...c.deps, ...dependsOn.filter((d: unknown) => typeof d === 'string')])];
    calls.push({ ...c, deps });
  }
  if (!calls.some((c) => SPECS[c.kind] !== undefined)) throw new MapperError('no AWS::BedrockAgentCore resource');
  return { calls: topoSort(calls) };
}

function topoSort(calls: ResourceCall[]): ResourceCall[] {
  const byId = new Map(calls.map((c) => [c.logicalId, c]));
  const out: ResourceCall[] = [];
  const done = new Set<string>();
  const pending = [...calls].sort((a, b) => KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  while (pending.length) {
    const i = pending.findIndex((c) => c.deps.every((d) => done.has(d) || !byId.has(d)));
    if (i < 0) throw new MapperError(`circular references among ${pending.map((c) => c.logicalId).join(', ')}`);
    const [c] = pending.splice(i, 1);
    out.push(c);
    done.add(c.logicalId);
  }
  return out;
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, values: Record<string, Record<string, string>>): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m, id: string, attr: string) => {
    const x = values[id]?.[attr];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return JSON.stringify(x).slice(1, -1);
  });
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { ac: BedrockAgentCoreControlClient; iam: IAMClient; lambda: LambdaClient; logs: CloudWatchLogsClient; sm: SecretsManagerClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      ac: new BedrockAgentCoreControlClient(clientConfig(conn)),
      iam: new IAMClient(clientConfig(conn)),
      lambda: new LambdaClient(clientConfig(conn)),
      logs: new CloudWatchLogsClient(clientConfig(conn)),
      sm: new SecretsManagerClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x as any, host);
    epochTimestamps(c.ac);
    clientCache.set(conn, c);
  }
  return c;
}

/** 時刻の項目（キー名が At / Time / Date で終わるもの）を落とす。 */
export function dropTimes(v: unknown): unknown {
  if (Array.isArray(v)) return v.map((x) => dropTimes(x));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).filter(([k]) => !/(At|Time|Date)$/.test(k)).map(([k, x]) => [k, dropTimes(x)]));
  return v;
}

/**
 * エミュレータ 1.0.1111 は応答の時刻の形が SDK のモデルと合わない（GetCapacityProvider などは数値を返して SDK は
 * 「RFC-3339 date-times must be expressed as strings」、CreateConfigurationBundle などは文字列を返して「Expected real number」）。
 * 逆シリアライズの前に生の本文から時刻の項目を落とす（判定にも往復比較にも使わない項目）。
 */
function epochTimestamps(client: { middlewareStack: { add: (mw: any, opts: any) => void } }): void {
  client.middlewareStack.add((next: any) => async (args: any) => {
    const out = await next(args);
    const res = out?.response;
    const ct = String(res?.headers?.['content-type'] ?? '');
    if (!res?.body || !/json/.test(ct)) return out;
    const chunks: Buffer[] = [];
    for await (const ch of res.body as AsyncIterable<Buffer>) chunks.push(Buffer.from(ch));
    const text = Buffer.concat(chunks).toString('utf8');
    let fixed = text;
    try {
      fixed = JSON.stringify(dropTimes(JSON.parse(text)));
    } catch {
      // JSON でなければそのまま
    }
    res.body = new Uint8Array(Buffer.from(fixed));
    return out;
  }, { step: 'deserialize', name: 'cdkpfEpochTimestamps', priority: 'low' });
}

const send = (c: BedrockAgentCoreControlClient, op: string, input: Record<string, unknown>): Promise<any> => {
  const Cmd = (acSdk as any)[`${op}Command`];
  if (typeof Cmd !== 'function') throw new Error(`no SDK command ${op}`);
  return c.send(new Cmd(input));
};

/** ValidationException の fieldList を message に足す。 */
export function errorText(e: any, message: string): string {
  const fl: any[] = Array.isArray(e?.fieldList) ? e.fieldList : [];
  const parts = fl.map((f) => `${String(f?.name ?? f?.path ?? '')}: ${String(f?.message ?? '')}`);
  return parts.length ? `${message} (${parts.join('; ')})` : message;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const pick = (o: any, path: string): unknown => path.split('.').reduce((x, k) => (isObj(x) ? x[k] : undefined), o);

/** 往復比較から外す項目: 送ったが Get に出ない（clientToken、tags、秘密の値、Get の形が違う）もの。 */
const NOT_ECHOED: Readonly<Record<string, readonly string[]>> = {
  '*': ['clientToken', 'tags'],
  'OAuth2CredentialProvider': ['oauth2ProviderConfigInput'],
  'PaymentCredentialProvider': ['providerConfigurationInput'],
  'ApiKeyCredentialProvider': ['apiKey', 'apiKeySecretConfig'],
  'Memory': ['memoryStrategies'],
  'Policy': ['validationMode'],
  'Runtime': ['cpuConfigurations'],
};

export function roundTripView(kind: string, input: Record<string, unknown>, idKeys: readonly string[] = []): Record<string, unknown> {
  const v = clone(input);
  // Get の入力になる親の ID（gatewayIdentifier、agentRuntimeId など）は応答の本文に戻らない
  for (const k of [...NOT_ECHOED['*'], ...(NOT_ECHOED[kind] ?? []), ...idKeys.filter((x) => x !== 'name' && x !== 'endpointName')]) delete v[k];
  if (kind === 'ResourcePolicy') delete v.resourceArn;
  if (kind === 'OnlineEvaluationConfig') delete v.enableOnCreate;
  return v;
}

const FAILED = /FAILED$/;
const TRANSITIONAL = /ING$/;

interface Made { readonly logicalId: string; readonly kind: string; readonly id: Record<string, string>; readonly sent: Record<string, any> }

/** 前回の呼び出しで消し損ねたもの（次の呼び出しの最初にもう一度消す）。 */
const leftovers: { conn: EmulatorConnection; run: () => Promise<unknown> }[] = [];

const listItems = (res: any): any[] => {
  for (const v of Object.values(res ?? {})) if (Array.isArray(v)) return v;
  return [];
};

/** list -> 各項目の ID -> 子を消してから delete。失敗は無視（最善努力）。 */
async function wipeList(c: BedrockAgentCoreControlClient, list: string, input: Record<string, string>, idKey: string, each: (id: string, item: any) => Promise<void>): Promise<void> {
  let items: any[] = [];
  try {
    items = listItems(await send(c, list, input));
  } catch {
    return;
  }
  for (const it of items) {
    const id = it?.[idKey];
    if (typeof id === 'string') await each(id, it).catch(() => undefined);
  }
}

const wiped = new WeakSet<EmulatorConnection>();

/**
 * 接続ごとに 1 度、前のプロセスの取りこぼし（AgentCore のリソースすべて。組み込みのブラウザと評価器は除く）を消す。
 * 名前の重複（ConflictException）で pass が偽の拒否にならないように（AGENTS.md の round 5 の教訓）。
 */
async function wipe(conn: EmulatorConnection, c: BedrockAgentCoreControlClient): Promise<void> {
  if (wiped.has(conn)) return;
  wiped.add(conn);
  const del = (spec: string, id: Record<string, string>) => deleteAndWait(c, SPECS[spec], id);
  await wipeList(c, 'ListGateways', {}, 'gatewayId', async (g) => {
    await wipeList(c, 'ListGatewayTargets', { gatewayIdentifier: g }, 'targetId', (t) => del('GatewayTarget', { gatewayIdentifier: g, targetId: t }));
    await wipeList(c, 'ListGatewayRules', { gatewayIdentifier: g }, 'ruleId', (t) => del('GatewayRule', { gatewayIdentifier: g, ruleId: t }));
    await wipeList(c, 'ListGatewayRateLimits', { gatewayIdentifier: g }, 'rateLimitId', (t) => del('GatewayRateLimit', { gatewayIdentifier: g, rateLimitId: t }));
    await del('Gateway', { gatewayIdentifier: g });
  });
  await wipeList(c, 'ListAgentRuntimes', {}, 'agentRuntimeId', async (r) => {
    await wipeList(c, 'ListAgentRuntimeEndpoints', { agentRuntimeId: r }, 'name', async (n) => {
      if (n !== 'DEFAULT') await del('RuntimeEndpoint', { agentRuntimeId: r, endpointName: n });
    });
    await del('Runtime', { agentRuntimeId: r });
  });
  await wipeList(c, 'ListHarnesses', {}, 'harnessId', async (h) => {
    await wipeList(c, 'ListHarnessEndpoints', { harnessId: h }, 'endpointName', async (n) => {
      if (n !== 'DEFAULT') await del('HarnessEndpoint', { harnessId: h, endpointName: n });
    });
    await del('Harness', { harnessId: h });
  });
  await wipeList(c, 'ListPolicyEngines', {}, 'policyEngineId', async (pe) => {
    await wipeList(c, 'ListPolicies', { policyEngineId: pe }, 'policyId', (x) => del('Policy', { policyEngineId: pe, policyId: x }));
    await del('PolicyEngine', { policyEngineId: pe });
  });
  await wipeList(c, 'ListOnlineEvaluationConfigs', {}, 'onlineEvaluationConfigId', (x) => del('OnlineEvaluationConfig', { onlineEvaluationConfigId: x }));
  await wipeList(c, 'ListEvaluators', {}, 'evaluatorId', async (x, it) => {
    if (!/^builtin/i.test(String(it?.evaluatorType ?? '')) && !x.startsWith('Builtin.')) await del('Evaluator', { evaluatorId: x });
  });
  await wipeList(c, 'ListMemories', {}, 'id', (x) => del('Memory', { memoryId: x }));
  await wipeList(c, 'ListCapacityProviders', {}, 'capacityProviderId', (x) => del('CapacityProvider', { capacityProviderId: x }));
  await wipeList(c, 'ListOauth2CredentialProviders', {}, 'name', (x) => del('OAuth2CredentialProvider', { name: x }));
  await wipeList(c, 'ListBrowsers', { type: 'CUSTOM' }, 'browserId', async (x) => {
    if (!x.startsWith('aws.')) await del('BrowserCustom', { browserId: x });
  });
  await wipeList(c, 'ListBrowserProfiles', {}, 'profileId', (x) => del('BrowserProfile', { profileId: x }));
  await wipeList(c, 'ListDatasets', {}, 'datasetId', (x) => del('Dataset', { datasetId: x }));
  await wipeList(c, 'ListConfigurationBundles', {}, 'bundleId', (x) => del('ConfigurationBundle', { bundleId: x }));
}

async function waitStable(c: BedrockAgentCoreControlClient, spec: Spec, id: Record<string, string>): Promise<any> {
  const deadline = Date.now() + 60_000;
  for (;;) {
    const got = await send(c, spec.get, id);
    const body = spec.getWrap ? got?.[spec.getWrap] : got;
    const st = String(body?.status ?? '');
    if (!TRANSITIONAL.test(st) || Date.now() > deadline) return body;
    await sleep(250);
  }
}

async function deleteAndWait(c: BedrockAgentCoreControlClient, spec: Spec, id: Record<string, string>): Promise<void> {
  for (let i = 0; ; i++) {
    try {
      await send(c, spec.del, id);
      break;
    } catch (e) {
      const se = serviceError(e);
      if (se?.code === 'ResourceNotFoundException') return;
      if (i >= 20) throw e;
      await sleep(500);
    }
  }
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    try {
      await send(c, spec.get, id);
    } catch {
      return;
    }
    await sleep(250);
  }
}

/** 共有の Lambda 実行ロール（接続ごとに 1 つ）。 */
const lambdaRole = new WeakMap<EmulatorConnection, Promise<string>>();
function sharedLambdaRole(conn: EmulatorConnection, iam: IAMClient): Promise<string> {
  let r = lambdaRole.get(conn);
  if (!r) {
    r = iam.send(new CreateRoleCommand({
      RoleName: `cdkpf-ac-fn-${randomBytes(4).toString('hex')}`,
      AssumeRolePolicyDocument: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] }),
    })).then((x) => String(x.Role?.Arn));
    lambdaRole.set(conn, r);
  }
  return r;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: AgentCoreApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cl = clients(conn);
  const c = cl.ac;
  for (const l of leftovers.splice(0)) if (l.conn === conn) await l.run().catch(() => undefined);
  await wipe(conn, c);
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se || se.status < 400) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    if (se.code === 'AccessDeniedException') return { outcome: 'inconclusive', stage, errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: errorText(e, se.message) };
  };
  const values: Record<string, Record<string, string>> = {};
  const made: Made[] = [];
  const suffix = randomBytes(4).toString('hex');
  try {
    for (const r of input.calls) {
      let sent: Record<string, any>;
      try {
        sent = replaceTokens(r.input, values);
      } catch (e) {
        return fail('tokens', e);
      }
      if (r.kind === 'role') {
        const name = `cdkpf-ac-${r.logicalId.slice(0, 30)}-${suffix}`;
        try {
          const res = await cl.iam.send(new CreateRoleCommand({ RoleName: name, AssumeRolePolicyDocument: sent.trust }));
          cleanup.push(async () => {
            for (const p of sent.policies) await cl.iam.send(new DeleteRolePolicyCommand({ RoleName: name, PolicyName: p.name })).catch(() => undefined);
            for (const a of sent.managed) await cl.iam.send(new DetachRolePolicyCommand({ RoleName: name, PolicyArn: a })).catch(() => undefined);
            await cl.iam.send(new DeleteRoleCommand({ RoleName: name }));
          });
          for (const p of sent.policies) await cl.iam.send(new PutRolePolicyCommand({ RoleName: name, PolicyName: p.name, PolicyDocument: p.doc }));
          for (const a of sent.managed) await cl.iam.send(new AttachRolePolicyCommand({ RoleName: name, PolicyArn: a })).catch(() => undefined);
          values[r.logicalId] = { '': name, 'Arn': String(res.Role?.Arn), 'RoleId': String(res.Role?.RoleId) };
        } catch (e) {
          return fail(`create role ${r.logicalId}`, e);
        }
        continue;
      }
      if (r.kind === 'function') {
        const name = typeof sent.name === 'string' ? sent.name : `cdkpf-ac-${r.logicalId.slice(0, 30)}-${suffix}`;
        try {
          const role = await sharedLambdaRole(conn, cl.iam);
          const res = await cl.lambda.send(new CreateFunctionCommand({
            FunctionName: name, Runtime: 'python3.12', Handler: 'index.handler', Role: role,
            Code: { ZipFile: zipOne('index.py', 'def handler(e, c):\n  return e\n') },
          }));
          cleanup.push(() => cl.lambda.send(new DeleteFunctionCommand({ FunctionName: name })));
          for (let i = 0; i < 40; i++) {
            const st = (await cl.lambda.send(new GetFunctionConfigurationCommand({ FunctionName: name }))).State;
            if (st !== 'Pending') break;
            await sleep(250);
          }
          values[r.logicalId] = { '': name, 'Arn': String(res.FunctionArn) };
        } catch (e) {
          return fail(`create function ${r.logicalId}`, e);
        }
        continue;
      }
      if (r.kind === 'logGroup') {
        const name = typeof sent.name === 'string' ? sent.name : `/cdkpf/ac/${r.logicalId}-${suffix}`;
        try {
          await cl.logs.send(new CreateLogGroupCommand({ logGroupName: name }));
          cleanup.push(() => cl.logs.send(new DeleteLogGroupCommand({ logGroupName: name })));
          values[r.logicalId] = { '': name, 'Arn': `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:${name}:*` };
        } catch (e) {
          return fail(`create log group ${r.logicalId}`, e);
        }
        continue;
      }
      if (r.kind === 'secret') {
        const name = `cdkpf-ac-${r.logicalId.slice(0, 30)}-${suffix}`;
        try {
          const res = await cl.sm.send(new CreateSecretCommand({ Name: name, ...(typeof sent.value === 'string' ? { SecretString: sent.value } : {}) }));
          cleanup.push(() => cl.sm.send(new DeleteSecretCommand({ SecretId: name, ForceDeleteWithoutRecovery: true })));
          values[r.logicalId] = { '': String(res.ARN), 'Id': String(res.ARN) };
        } catch (e) {
          return fail(`create secret ${r.logicalId}`, e);
        }
        continue;
      }
      const spec = SPECS[r.kind];
      let res: any;
      try {
        res = await send(c, spec.op, { ...sent, ...(r.kind === 'ResourcePolicy' ? {} : { clientToken: randomBytes(20).toString('hex') }) });
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      const body = spec.wrap ? res?.[spec.wrap] : res;
      const merged = { ...sent, ...body };
      const attrs: Record<string, string> = {};
      for (const [attr, at] of Object.entries(spec.attrs)) {
        const x = pick(merged, at);
        if (x !== undefined && x !== null) attrs[attr] = typeof x === 'string' ? x : JSON.stringify(x);
      }
      attrs[''] = spec.ref.map((x) => attrs[x] ?? '').join('|');
      let id: Record<string, string>;
      try {
        id = spec.id(attrs, sent);
      } catch (e) {
        return fail(`id ${r.logicalId}`, e);
      }
      if (Object.values(id).some((x) => typeof x !== 'string' || x === '')) return fail(`id ${r.logicalId}`, new Error(`no identifier in the ${spec.op} response: ${JSON.stringify(res).slice(0, 200)}`));
      values[r.logicalId] = attrs;
      const del = () => deleteAndWait(c, spec, id);
      cleanup.push(del);
      made.push({ logicalId: r.logicalId, kind: r.kind, id, sent });
      // 状態が *ING を抜けるまで待つ。FAILED は拒否（CloudFormation もそこで CREATE_FAILED にする）
      let got: any;
      try {
        got = await waitStable(c, spec, id);
      } catch (e) {
        return fail(`get ${r.logicalId}`, e);
      }
      const st = String(got?.status ?? '');
      if (FAILED.test(st)) {
        const why = got?.failureReason ?? got?.statusReasons ?? '';
        return { outcome: 'rejected', errorCode: st, errorMessage: typeof why === 'string' ? why : JSON.stringify(why) };
      }
    }
    const mismatches: string[] = [];
    for (const x of made) {
      const spec = SPECS[x.kind];
      let got: any;
      try {
        const g = await send(c, spec.get, x.id);
        got = spec.getWrap ? g?.[spec.getWrap] : g;
      } catch (e) {
        return fail(`get ${x.logicalId}`, e);
      }
      let view = roundTripView(x.kind, x.sent, Object.keys(x.id));
      if (x.kind === 'ResourcePolicy' && typeof view.policy === 'string' && typeof got?.policy === 'string') {
        try {
          if (JSON.stringify(canonicalJson(JSON.parse(view.policy))) === JSON.stringify(canonicalJson(JSON.parse(got.policy)))) view = {};
        } catch {
          // 文字列のまま比べる
        }
      }
      mismatches.push(...subsetMismatches(canonicalJson(view), canonicalJson(got ?? {}), `${x.logicalId}.`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) {
      await f().catch(() => {
        leftovers.push({ conn, run: f });
      });
    }
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするリソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => kindOf(rs[x]?.Type) !== undefined);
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

/** 列挙値の代表（キー名ごと）。 */
const ENUMS: Record<string, unknown[]> = {
  NetworkMode: ['PUBLIC', 'VPC', 'SANDBOX', 'public', ''],
  ProtocolType: ['MCP', 'HTTP', 'A2A', 'mcp', ''],
  AuthorizerType: ['AWS_IAM', 'CUSTOM_JWT', 'NONE', 'aws_iam', ''],
  ServerProtocol: ['HTTP', 'MCP', 'A2A', 'AGUI', 'http'],
  CredentialProviderType: ['GATEWAY_IAM_ROLE', 'OAUTH', 'API_KEY', 'JWT_PASSTHROUGH', 'gateway_iam_role'],
  CredentialProviderVendor: ['GoogleOauth2', 'GithubOauth2', 'SlackOauth2', 'CustomOauth2', 'MicrosoftOauth2', 'Bogus'],
  Level: ['SESSION', 'TRACE', 'TOOL_CALL', 'session'],
  ExceptionLevel: ['DEBUG', 'debug', ''],
  SearchType: ['SEMANTIC', 'semantic'],
  Runtime: ['PYTHON_3_10', 'PYTHON_3_11', 'PYTHON_3_12', 'PYTHON_3_13', 'PYTHON_3_9', 'python3.12'],
  EnforcementMode: ['ENFORCE', 'LOG_ONLY', 'enforce'],
  ValidationMode: ['FAIL_ON_ANY_FINDINGS', 'IGNORE_ALL_FINDINGS', 'x'],
  ExecutionStatus: ['ENABLED', 'DISABLED'],
  VolumeType: ['gp3', 'gp2', 'io1', 'io2', 'st1', 'sc1', 'standard', 'GP3'],
  Type: ['object', 'string', 'number', 'integer', 'boolean', 'array', 'null', 'Object'],
  Location: ['HEADER', 'QUERY_PARAMETER', 'header'],
  InterceptionPoints: ['REQUEST', 'RESPONSE', 'request'],
  Action: ['ALLOW', 'DENY', 'allow'],
  ClientSecretSource: ['MANAGED', 'EXTERNAL', 'managed'],
};

const NAME_SAMPLES = ['a', 'A_1', 'a-b', '1a', '_a', 'a b', 'a'.repeat(48), 'a'.repeat(49), 'a'.repeat(64), 'a'.repeat(100), ''];
const STRINGS: Record<string, string[]> = {
  AgentRuntimeName: NAME_SAMPLES,
  Name: NAME_SAMPLES,
  EndpointName: NAME_SAMPLES,
  HarnessName: NAME_SAMPLES,
  BundleName: NAME_SAMPLES,
  DatasetName: NAME_SAMPLES,
  EvaluatorName: NAME_SAMPLES,
  OnlineEvaluationConfigName: NAME_SAMPLES,
  Description: ['', 'd', 'a'.repeat(1200), 'a'.repeat(4097)],
  ContainerUri: ['123456789012.dkr.ecr.us-east-1.amazonaws.com/r:latest', 'public.ecr.aws/docker/library/python:3.12-slim', 'python:3.12', 'not a uri', ''],
  ModelId: ['us.anthropic.claude-sonnet-4-5-20250929-v1:0', 'anthropic.claude-3-haiku-20240307-v1:0', 'bogus', ''],
  DiscoveryUrl: ['https://example.com/.well-known/openid-configuration', 'http://example.com/.well-known/openid-configuration', 'https://example.com', 'not a url', ''],
  Endpoint: ['https://example.com/mcp', 'http://example.com/mcp', 'https://example.com', 'example.com', ''],
  Prefix: ['agent.zip', '', 'a/b.zip'],
  RoleArn: ['arn:aws:iam::999999999999:role/cdkpf-nosuch-role', 'arn:aws:iam::000000000000:role/nope', 'not-an-arn'],
  KmsKeyArn: ['arn:aws:kms:us-west-2:000000000000:key/1234abcd-12ab-34cd-56ef-1234567890ab', 'not-an-arn'],
  EncryptionKeyArn: ['arn:aws:kms:us-west-2:000000000000:key/1234abcd-12ab-34cd-56ef-1234567890ab', 'not-an-arn'],
  LambdaArn: ['arn:aws:lambda:us-west-2:000000000000:function:cdkpf-other-region', 'not-an-arn'],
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
    const strs = STRINGS[key];
    if (strs) for (const e of strs) if (e !== v) yield ['format', setAt(base, at, e)];
    if (typeof v === 'number') {
      for (const n of [v - 1, v + 1, 0, -1, v * 10, Math.floor(v / 2)]) if (n !== v) yield ['boundary', setAt(base, at, n)];
    } else if (typeof v === 'string' && v !== '' && !enums && !strs) yield ['empty-string', setAt(base, at, '')];
    if (typeof v === 'boolean') yield ['enum', setAt(base, at, !v)];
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

export const bedrockagentcore: ApiFamily = {
  name: 'bedrockagentcore',
  resourceTypes: [...Object.keys(SPECS), ...Object.keys(UNIMPLEMENTED)].map((k) => `${NS}${k}`),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-agentcore-')).sort(),
  translationLoss: {},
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
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => kindOf(rs[x]?.Type) !== undefined).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
