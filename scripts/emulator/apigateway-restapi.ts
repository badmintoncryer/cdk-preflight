/**
 * emulator-sweep の API Gateway REST ファミリー:
 *   AWS::ApiGateway::RestApi           -> CreateRestApi（Body があれば ImportRestApi、Name は続けて UpdateRestApi /name。BodyS3Location は写さない）
 *   AWS::ApiGateway::Resource          -> CreateResource
 *   AWS::ApiGateway::Method            -> PutMethod + PutMethodResponse（MethodResponses ごと）+ PutIntegration + PutIntegrationResponse（IntegrationResponses ごと）
 *   AWS::ApiGateway::Deployment        -> CreateDeployment（StageDescription のうち API が作成時に取れないものは UpdateStage）
 *   AWS::ApiGateway::Stage             -> CreateStage + UpdateStage（MethodSettings / AccessLogSetting / ClientCertificateId はパッチ操作）
 *   AWS::ApiGateway::Authorizer        -> CreateAuthorizer
 *   AWS::ApiGateway::Model             -> CreateModel（オブジェクトの Schema は JSON 文字列にする）
 *   AWS::ApiGateway::RequestValidator  -> CreateRequestValidator
 *   AWS::ApiGateway::GatewayResponse   -> PutGatewayResponse
 *   AWS::ApiGateway::UsagePlan         -> CreateUsagePlan
 *   AWS::ApiGateway::ApiKey            -> CreateApiKey
 *   AWS::ApiGateway::UsagePlanKey      -> CreateUsagePlanKey
 *   AWS::ApiGateway::DocumentationPart -> CreateDocumentationPart
 *   AWS::ApiGateway::DomainName        -> CreateDomainName
 *   AWS::ApiGateway::VpcLink           -> CreateVpcLink
 * 読み戻しは対応する Get 呼び出し、後片付けは作った逆順に DeleteUsagePlanKey 以外の Delete*（API の子リソースは DeleteRestApi でまとめて消える）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを依存順（DependsOn と Ref / GetAtt / Fn::Sub の ${X}、
 * 同順位は論理 ID 順）に 1 つずつ API に写して送り、ApiGateway のどれか 1 つが拒否されればスタックと同じく拒否とする。
 * 前提になる AWS::IAM::Role（接続ごとに 1 つを共有）/ AWS::Lambda::Function（ZipFile を index.py にして一意な名前で）/
 * AWS::Lambda::Permission（AddPermission にそのまま）は先に作る。前提リソースの拒否は判定にしない（inconclusive）。
 *
 * 代役（エミュレータに作らず、Ref / GetAtt の値だけを形どおりに作る）: AWS::EC2::VPC / Subnet / VPCEndpoint、
 * AWS::ElasticLoadBalancingV2::LoadBalancer、AWS::S3::Bucket、AWS::KinesisFirehose::DeliveryStream、AWS::Logs::LogGroup、
 * AWS::Cognito::UserPool。エミュレータの API Gateway はこれらを引かない（2026-12-10 実測: 存在しない vpce- の
 * VpcEndpointIds で CreateRestApi、存在しない NLB の ARN で CreateVpcLink、存在しない Firehose / ロググループの ARN で
 * UpdateStage /accessLogSettings/destinationArn がどれも通る）。中身のプロパティは知っているものだけを許し、送らない。
 *
 * CloudFormation は PascalCase、API は camelCase。名前が変わるのは RestApi.ApiKeySourceType -> apiKeySource、
 * UsagePlan.UsagePlanName -> name、Stage.CanarySetting -> canarySettings、Deployment.DeploymentCanarySettings -> canarySettings、
 * Authorizer.ProviderARNs -> providerARNs。Tags は [{Key, Value}] のリストから map に、Policy / Schema は JSON 文字列にする。
 * 写し方の前提:
 *   - Method の AuthorizationType を省くと NONE を送る（PutMethod は必須、CloudFormation が既定を入れる）。
 *   - Stage の MethodSettings[] は `${ResourcePath}/${HttpMethod}/<設定>` のパッチ パスにする（ResourcePath は CloudFormation で
 *     既に ~1 エスケープ済みの形で書く。本物の AWS のエラー文 `Invalid method setting path: badpath/GET/metrics/enabled` と
 *     `/*\/FOO/metrics/enabled` がこのつなぎ方を示す）。
 *   - 名前を省いた Model / UsagePlan / ApiKey / Stage は、CloudFormation と同じく生成した名前で作る。
 *   - DomainName の `{{resolve:ssm:/cdkpf/fixtures/acm/...}}`（ベンチの検証済み証明書）は証明書 ARN の形に置き換える。
 *   - AWS::StackName は固定の名前 `cdkpf-emu` にする。
 * 未知のプロパティ、それ以外の組み込み関数、対象以外のリソース（カスタムリソースなど）は MapperError。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-api-gateway ほかは emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as gw from '@aws-sdk/client-api-gateway';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { AddPermissionCommand, CreateFunctionCommand, DeleteFunctionCommand, GetFunctionCommand, LambdaClient } from '@aws-sdk/client-lambda';
// eslint-disable-next-line import/no-extraneous-dependencies
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import { order } from './apigatewayv2-api';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- mapper

const G = 'AWS::ApiGateway::';
export const REST_API = `${G}RestApi`;
const RESOURCE = `${G}Resource`;
const METHOD = `${G}Method`;
const DEPLOYMENT = `${G}Deployment`;
const STAGE = `${G}Stage`;
const AUTHORIZER = `${G}Authorizer`;
const MODEL = `${G}Model`;
const VALIDATOR = `${G}RequestValidator`;
const GATEWAY_RESPONSE = `${G}GatewayResponse`;
const USAGE_PLAN = `${G}UsagePlan`;
const API_KEY = `${G}ApiKey`;
const USAGE_PLAN_KEY = `${G}UsagePlanKey`;
const DOC_PART = `${G}DocumentationPart`;
const DOMAIN = `${G}DomainName`;
const VPC_LINK = `${G}VpcLink`;
const ROLE = 'AWS::IAM::Role';
const FUNCTION = 'AWS::Lambda::Function';
const PERMISSION = 'AWS::Lambda::Permission';
const JUDGED = [REST_API, RESOURCE, METHOD, DEPLOYMENT, STAGE, AUTHORIZER, MODEL, VALIDATOR, GATEWAY_RESPONSE, USAGE_PLAN, API_KEY, USAGE_PLAN_KEY, DOC_PART, DOMAIN, VPC_LINK];
const PREREQ = [ROLE, FUNCTION, PERMISSION];

/** 代役: エミュレータに作らない前提リソース（許すプロパティ）。 */
const STAND_INS: Record<string, readonly string[]> = {
  'AWS::EC2::VPC': ['CidrBlock', 'EnableDnsHostnames', 'EnableDnsSupport', 'Tags'],
  'AWS::EC2::Subnet': ['VpcId', 'CidrBlock', 'AvailabilityZone', 'Tags'],
  'AWS::EC2::VPCEndpoint': ['VpcId', 'VpcEndpointType', 'ServiceName', 'SubnetIds', 'SecurityGroupIds', 'PrivateDnsEnabled', 'PolicyDocument'],
  'AWS::ElasticLoadBalancingV2::LoadBalancer': ['Type', 'Scheme', 'Subnets', 'Name'],
  'AWS::S3::Bucket': ['BucketName'],
  'AWS::KinesisFirehose::DeliveryStream': ['DeliveryStreamName', 'DeliveryStreamType', 'ExtendedS3DestinationConfiguration', 'S3DestinationConfiguration'],
  'AWS::Logs::LogGroup': ['LogGroupName', 'RetentionInDays'],
  'AWS::Cognito::UserPool': ['UserPoolName'],
};
const TYPES = [...JUDGED, ...PREREQ, ...Object.keys(STAND_INS)];

/** 呼び出し時に置き換える占位。 */
export const TOKEN = {
  account: '<<account>>',
  region: '<<region>>',
  ref: (id: string) => `<<ref:${id}>>`,
  att: (id: string, attr: string) => `<<att:${id}.${attr}>>`,
  cert: '<<cert>>',
};
const TOKEN_RE = /<<(account|region|cert|ref|att):?([^>]*)>>/g;
export const STACK_NAME = 'cdkpf-emu';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

type Resources = Record<string, any>;

const PSEUDO: Record<string, string> = {
  'AWS::Region': TOKEN.region,
  'AWS::AccountId': TOKEN.account,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': STACK_NAME,
};

/** GetAtt で写せる属性（リソースタイプ -> 属性）。 */
const ATTRS: Record<string, readonly string[]> = {
  [REST_API]: ['RestApiId', 'RootResourceId'],
  [RESOURCE]: ['ResourceId'],
  [DEPLOYMENT]: ['DeploymentId'],
  [AUTHORIZER]: ['AuthorizerId'],
  [VALIDATOR]: ['RequestValidatorId'],
  [USAGE_PLAN]: ['Id'],
  [API_KEY]: ['APIKeyId'],
  [DOC_PART]: ['DocumentationPartId'],
  [DOMAIN]: ['DistributionDomainName', 'DistributionHostedZoneId', 'RegionalDomainName', 'RegionalHostedZoneId', 'DomainNameArn'],
  [VPC_LINK]: ['VpcLinkId'],
  [FUNCTION]: ['Arn'],
  [ROLE]: ['Arn'],
  'AWS::S3::Bucket': ['Arn'],
  'AWS::KinesisFirehose::DeliveryStream': ['Arn'],
  'AWS::Logs::LogGroup': ['Arn'],
  'AWS::Cognito::UserPool': ['Arn', 'ProviderName', 'ProviderURL', 'UserPoolId'],
  'AWS::ElasticLoadBalancingV2::LoadBalancer': ['LoadBalancerArn'],
};

function refToken(id: string, res: Resources, where: string): string {
  if (PSEUDO[id] !== undefined) return PSEUDO[id];
  const t = res[id]?.Type;
  if (!t) throw new MapperError(`${where}: Ref to ${id} (not a resource)`);
  if (t === ROLE || t === PERMISSION || t === GATEWAY_RESPONSE || t === METHOD || t === USAGE_PLAN_KEY) throw new MapperError(`${where}: Ref to ${id} (${t}) is not mapped`);
  return TOKEN.ref(id);
}

function attToken(id: string, attr: string, res: Resources, where: string): string {
  const t = res[id]?.Type;
  if (!t || !(ATTRS[t] ?? []).includes(attr)) throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} is not mapped`);
  return TOKEN.att(id, attr);
}

const CERT_SSM = /^\{\{resolve:ssm:\/cdkpf\/fixtures\/acm\/[^}]+\}\}$/;

/** 文字列になる値: リテラル、擬似パラメータ、テンプレートのリソースへの Ref / GetAtt、Fn::Sub。 */
export function str(v: unknown, res: Resources, where: string): string {
  if (typeof v === 'string') {
    if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
    return v;
  }
  if (typeof v === 'number') return String(v);
  if (isObj(v) && Object.keys(v).length === 1) {
    if (typeof v.Ref === 'string') return refToken(v.Ref, res, where);
    if (Array.isArray(v['Fn::GetAtt']) || typeof v['Fn::GetAtt'] === 'string') {
      const [id, attr] = Array.isArray(v['Fn::GetAtt']) ? v['Fn::GetAtt'] : String(v['Fn::GetAtt']).split('.');
      return attToken(String(id), String(attr), res, where);
    }
    if (typeof v['Fn::Sub'] === 'string') {
      return v['Fn::Sub'].replace(/\$\{([^}!]+)\}/g, (_m: string, name: string) => {
        const [id, attr] = name.split('.');
        return attr === undefined ? refToken(id, res, where) : attToken(id, attr, res, where);
      });
    }
  }
  throw new MapperError(`${where}: not a mappable string: ${JSON.stringify(v)}`);
}

function num(v: unknown, where: string): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number literal: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean literal: ${JSON.stringify(v)}`);
}

type Conv = (v: unknown, res: Resources, where: string) => unknown;
const S: Conv = (v, res, w) => str(v, res, w);
const N: Conv = (v, _r, w) => num(v, w);
const B: Conv = (v, _r, w) => bool(v, w);
const L = (c: Conv): Conv => (v, res, w) => {
  if (!Array.isArray(v)) throw new MapperError(`${w}: not a list`);
  return v.map((x, i) => c(x, res, `${w}[${i}]`));
};
const M = (c: Conv): Conv => (v, res, w) => {
  if (!isObj(v)) throw new MapperError(`${w}: not a map`);
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, c(x, res, `${w}.${k}`)]));
};
/** CloudFormation のキー -> [API のキー, 写し方]。 */
type Spec = Record<string, readonly [string, Conv]>;
function mapSpec(v: unknown, spec: Spec, res: Resources, w: string): Record<string, unknown> {
  if (!isObj(v)) throw new MapperError(`${w}: not an object`);
  only(v, Object.keys(spec), w);
  const out: Record<string, unknown> = {};
  for (const [k, [api, c]] of Object.entries(spec)) if (v[k] !== undefined) out[api] = c(v[k], res, `${w}.${k}`);
  return out;
}
const O = (spec: Spec): Conv => (v, res, w) => mapSpec(v, spec, res, w);
/** JSON の中の 1 キーの組み込み関数だけを文字列に解いた素の JSON。 */
function plain(v: unknown, res: Resources, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => plain(x, res, `${where}[${i}]`));
  if (isObj(v)) {
    const k = Object.keys(v);
    if (k.length === 1 && (k[0] === 'Ref' || k[0].startsWith('Fn::'))) return str(v, res, where);
    return Object.fromEntries(Object.entries(v).map(([kk, x]) => [kk, plain(x, res, `${where}.${kk}`)]));
  }
  return v;
}
/** オブジェクトなら JSON 文字列に、文字列はそのまま（CloudFormation の Json 型プロパティ）。 */
const J: Conv = (v, res, w) => (typeof v === 'string' ? str(v, res, w) : JSON.stringify(plain(v, res, w)));
const CERT: Conv = (v, res, w) => (typeof v === 'string' && CERT_SSM.test(v) ? TOKEN.cert : str(v, res, w));
/** [{Key, Value}] -> map。同じ Key が 2 回あると map で 1 つ消えるので MapperError。 */
export const TAGS: Conv = (v, res, w) => {
  if (!Array.isArray(v)) throw new MapperError(`${w}: not a list`);
  const out: Record<string, string> = {};
  v.forEach((t, i) => {
    const wt = `${w}[${i}]`;
    if (!isObj(t)) throw new MapperError(`${wt}: not an object`);
    only(t, ['Key', 'Value'], wt);
    const k = str(t.Key, res, `${wt}.Key`);
    if (k in out) throw new MapperError(`${wt}.Key: duplicate ${k} cannot be expressed in the API map`);
    out[k] = str(t.Value, res, `${wt}.Value`);
  });
  return out;
};

const ENDPOINT = O({ Types: ['types', L(S)], VpcEndpointIds: ['vpcEndpointIds', L(S)], IpAddressType: ['ipAddressType', S] });
const THROTTLE = O({ BurstLimit: ['burstLimit', N], RateLimit: ['rateLimit', N] });
const CANARY_STAGE = O({ DeploymentId: ['deploymentId', S], PercentTraffic: ['percentTraffic', N], StageVariableOverrides: ['stageVariableOverrides', M(S)], UseStageCache: ['useStageCache', B] });
const CANARY_DEPLOYMENT = O({ PercentTraffic: ['percentTraffic', N], StageVariableOverrides: ['stageVariableOverrides', M(S)], UseStageCache: ['useStageCache', B] });

const SPEC: Record<string, Spec> = {
  [REST_API]: {
    Name: ['name', S], Description: ['description', S], Version: ['version', S], CloneFrom: ['cloneFrom', S], BinaryMediaTypes: ['binaryMediaTypes', L(S)],
    MinimumCompressionSize: ['minimumCompressionSize', N], ApiKeySourceType: ['apiKeySource', S], EndpointConfiguration: ['endpointConfiguration', ENDPOINT],
    Policy: ['policy', J], Tags: ['tags', TAGS], DisableExecuteApiEndpoint: ['disableExecuteApiEndpoint', B], SecurityPolicy: ['securityPolicy', S],
    EndpointAccessMode: ['endpointAccessMode', S],
  },
  [RESOURCE]: { RestApiId: ['restApiId', S], ParentId: ['parentId', S], PathPart: ['pathPart', S] },
  [AUTHORIZER]: {
    RestApiId: ['restApiId', S], Name: ['name', S], Type: ['type', S], ProviderARNs: ['providerARNs', L(S)], AuthType: ['authType', S],
    AuthorizerUri: ['authorizerUri', S], AuthorizerCredentials: ['authorizerCredentials', S], IdentitySource: ['identitySource', S],
    IdentityValidationExpression: ['identityValidationExpression', S], AuthorizerResultTtlInSeconds: ['authorizerResultTtlInSeconds', N],
  },
  [MODEL]: { RestApiId: ['restApiId', S], Name: ['name', S], Description: ['description', S], Schema: ['schema', J], ContentType: ['contentType', S] },
  [VALIDATOR]: { RestApiId: ['restApiId', S], Name: ['name', S], ValidateRequestBody: ['validateRequestBody', B], ValidateRequestParameters: ['validateRequestParameters', B] },
  [GATEWAY_RESPONSE]: {
    RestApiId: ['restApiId', S], ResponseType: ['responseType', S], StatusCode: ['statusCode', S], ResponseParameters: ['responseParameters', M(S)],
    ResponseTemplates: ['responseTemplates', M(S)],
  },
  [USAGE_PLAN]: {
    UsagePlanName: ['name', S], Description: ['description', S],
    ApiStages: ['apiStages', L(O({ ApiId: ['apiId', S], Stage: ['stage', S], Throttle: ['throttle', M(THROTTLE)] }))],
    Throttle: ['throttle', THROTTLE], Quota: ['quota', O({ Limit: ['limit', N], Offset: ['offset', N], Period: ['period', S] })], Tags: ['tags', TAGS],
  },
  [API_KEY]: {
    Name: ['name', S], Description: ['description', S], Enabled: ['enabled', B], GenerateDistinctId: ['generateDistinctId', B], Value: ['value', S],
    StageKeys: ['stageKeys', L(O({ RestApiId: ['restApiId', S], StageName: ['stageName', S] }))], CustomerId: ['customerId', S], Tags: ['tags', TAGS],
  },
  [USAGE_PLAN_KEY]: { UsagePlanId: ['usagePlanId', S], KeyId: ['keyId', S], KeyType: ['keyType', S] },
  [DOC_PART]: {
    RestApiId: ['restApiId', S], Properties: ['properties', S],
    Location: ['location', O({ Type: ['type', S], Path: ['path', S], Method: ['method', S], StatusCode: ['statusCode', S], Name: ['name', S] })],
  },
  [DOMAIN]: {
    DomainName: ['domainName', S], CertificateArn: ['certificateArn', CERT], RegionalCertificateArn: ['regionalCertificateArn', CERT],
    EndpointConfiguration: ['endpointConfiguration', O({ Types: ['types', L(S)], IpAddressType: ['ipAddressType', S] })], Tags: ['tags', TAGS],
    SecurityPolicy: ['securityPolicy', S], MutualTlsAuthentication: ['mutualTlsAuthentication', O({ TruststoreUri: ['truststoreUri', S], TruststoreVersion: ['truststoreVersion', S] })],
    OwnershipVerificationCertificateArn: ['ownershipVerificationCertificateArn', CERT], RoutingMode: ['routingMode', S], EndpointAccessMode: ['endpointAccessMode', S],
  },
  [VPC_LINK]: { Name: ['name', S], Description: ['description', S], TargetArns: ['targetArns', L(S)], Tags: ['tags', TAGS] },
};

const METHOD_SPEC: Spec = {
  RestApiId: ['restApiId', S], ResourceId: ['resourceId', S], HttpMethod: ['httpMethod', S], AuthorizationType: ['authorizationType', S],
  AuthorizerId: ['authorizerId', S], ApiKeyRequired: ['apiKeyRequired', B], OperationName: ['operationName', S], RequestParameters: ['requestParameters', M(B)],
  RequestModels: ['requestModels', M(S)], RequestValidatorId: ['requestValidatorId', S], AuthorizationScopes: ['authorizationScopes', L(S)],
};
const INTEGRATION_SPEC: Spec = {
  Type: ['type', S], IntegrationHttpMethod: ['integrationHttpMethod', S], Uri: ['uri', S], ConnectionType: ['connectionType', S], ConnectionId: ['connectionId', S],
  Credentials: ['credentials', S], RequestParameters: ['requestParameters', M(S)], RequestTemplates: ['requestTemplates', M(S)],
  PassthroughBehavior: ['passthroughBehavior', S], CacheNamespace: ['cacheNamespace', S], CacheKeyParameters: ['cacheKeyParameters', L(S)],
  ContentHandling: ['contentHandling', S], TimeoutInMillis: ['timeoutInMillis', N], ResponseTransferMode: ['responseTransferMode', S],
  IntegrationTarget: ['integrationTarget', S],
};
const INTEGRATION_RESPONSE_SPEC: Spec = {
  StatusCode: ['statusCode', S], SelectionPattern: ['selectionPattern', S], ResponseParameters: ['responseParameters', M(S)],
  ResponseTemplates: ['responseTemplates', M(S)], ContentHandling: ['contentHandling', S],
};
const METHOD_RESPONSE_SPEC: Spec = { StatusCode: ['statusCode', S], ResponseParameters: ['responseParameters', M(B)], ResponseModels: ['responseModels', M(S)] };

/** MethodSetting の CloudFormation 名 -> パッチ パスの末尾 / GetStage の methodSettings の項目名 / 値の型。 */
const METHOD_SETTING: Record<string, readonly [path: string, field: string, conv: Conv]> = {
  MetricsEnabled: ['metrics/enabled', 'metricsEnabled', B],
  DataTraceEnabled: ['logging/dataTrace', 'dataTraceEnabled', B],
  LoggingLevel: ['logging/loglevel', 'loggingLevel', S],
  ThrottlingBurstLimit: ['throttling/burstLimit', 'throttlingBurstLimit', N],
  ThrottlingRateLimit: ['throttling/rateLimit', 'throttlingRateLimit', N],
  CachingEnabled: ['caching/enabled', 'cachingEnabled', B],
  CacheTtlInSeconds: ['caching/ttlInSeconds', 'cacheTtlInSeconds', N],
  CacheDataEncrypted: ['caching/dataEncrypted', 'cacheDataEncrypted', B],
};

/** UpdateStage のパッチ操作 1 つ（値は文字列で送る）。 */
export interface Patch { readonly op: 'replace'; readonly path: string; readonly value: string }

/** MethodSettings[] -> パッチ操作。ResourcePath と HttpMethod はそのままつなぐ（CloudFormation と同じ）。 */
export function methodSettingPatches(v: unknown, res: Resources, w: string): Patch[] {
  if (!Array.isArray(v)) throw new MapperError(`${w}: not a list`);
  const out: Patch[] = [];
  v.forEach((m, i) => {
    const wm = `${w}[${i}]`;
    if (!isObj(m)) throw new MapperError(`${wm}: not an object`);
    only(m, ['ResourcePath', 'HttpMethod', ...Object.keys(METHOD_SETTING)], wm);
    // CloudFormation の既定は全体（/* と *）
    const rp = m.ResourcePath === undefined ? '/*' : str(m.ResourcePath, res, `${wm}.ResourcePath`);
    const hm = m.HttpMethod === undefined ? '*' : str(m.HttpMethod, res, `${wm}.HttpMethod`);
    for (const [k, [p, , c]] of Object.entries(METHOD_SETTING)) {
      if (m[k] === undefined) continue;
      out.push({ op: 'replace', path: `${rp}/${hm}/${p}`, value: String(c(m[k], res, `${wm}.${k}`)) });
    }
  });
  return out;
}

function accessLogPatches(v: unknown, res: Resources, w: string): Patch[] {
  if (!isObj(v)) throw new MapperError(`${w}: not an object`);
  only(v, ['DestinationArn', 'Format'], w);
  const out: Patch[] = [];
  if (v.DestinationArn !== undefined) out.push({ op: 'replace', path: '/accessLogSettings/destinationArn', value: str(v.DestinationArn, res, `${w}.DestinationArn`) });
  if (v.Format !== undefined) out.push({ op: 'replace', path: '/accessLogSettings/format', value: str(v.Format, res, `${w}.Format`) });
  return out;
}

export interface Step {
  readonly id: string;
  readonly type: string;
  /** 判定するリソース（ApiGateway）なら true。前提リソースの拒否は inconclusive にする。 */
  readonly judged: boolean;
  /** 主の呼び出しの入力。 */
  readonly input: Record<string, any>;
  /** RestApi の Body: ImportRestApi で送る（input は ImportRestApi の入力、name は続く UpdateRestApi）。 */
  readonly importApi?: { readonly name?: string };
  /** Method: PutMethodResponse / PutIntegration / PutIntegrationResponse。 */
  readonly methodResponses?: Record<string, any>[];
  readonly integration?: Record<string, any>;
  readonly integrationResponses?: Record<string, any>[];
  /** Stage / Deployment: 作成に続く UpdateStage のパッチ操作。 */
  readonly patches?: Patch[];
  /** 代役（呼び出さない）。 */
  readonly standIn?: boolean;
}

const genName = (prefix: string) => `${prefix}${randomBytes(5).toString('hex')}`;

function mapMethod(id: string, p: Record<string, any>, res: Resources, where: string): Step {
  only(p, [...Object.keys(METHOD_SPEC), 'Integration', 'MethodResponses'], where);
  const { Integration, MethodResponses, ...rest } = p;
  const input = mapSpec(rest, METHOD_SPEC, res, where);
  input.authorizationType ??= 'NONE';
  const methodResponses = MethodResponses === undefined ? [] : (() => {
    if (!Array.isArray(MethodResponses)) throw new MapperError(`${where}.MethodResponses: not a list`);
    return MethodResponses.map((r, i) => mapSpec(r, METHOD_RESPONSE_SPEC, res, `${where}.MethodResponses[${i}]`));
  })();
  let integration: Record<string, any> | undefined;
  let integrationResponses: Record<string, any>[] = [];
  if (Integration !== undefined) {
    const wi = `${where}.Integration`;
    if (!isObj(Integration)) throw new MapperError(`${wi}: not an object`);
    const { IntegrationResponses, ...irest } = Integration;
    only(Integration, [...Object.keys(INTEGRATION_SPEC), 'IntegrationResponses'], wi);
    integration = mapSpec(irest, INTEGRATION_SPEC, res, wi);
    if (IntegrationResponses !== undefined) {
      if (!Array.isArray(IntegrationResponses)) throw new MapperError(`${wi}.IntegrationResponses: not a list`);
      integrationResponses = IntegrationResponses.map((r, i) => mapSpec(r, INTEGRATION_RESPONSE_SPEC, res, `${wi}.IntegrationResponses[${i}]`));
    }
  }
  return { id, type: METHOD, judged: true, input, methodResponses, integration, integrationResponses };
}

function mapStage(id: string, p: Record<string, any>, res: Resources, where: string): Step {
  const spec: Spec = {
    RestApiId: ['restApiId', S], StageName: ['stageName', S], DeploymentId: ['deploymentId', S], Description: ['description', S],
    CacheClusterEnabled: ['cacheClusterEnabled', B], CacheClusterSize: ['cacheClusterSize', S], Variables: ['variables', M(S)],
    DocumentationVersion: ['documentationVersion', S], CanarySetting: ['canarySettings', CANARY_STAGE], TracingEnabled: ['tracingEnabled', B], Tags: ['tags', TAGS],
  };
  only(p, [...Object.keys(spec), 'MethodSettings', 'AccessLogSetting', 'ClientCertificateId'], where);
  const { MethodSettings, AccessLogSetting, ClientCertificateId, ...rest } = p;
  const input = mapSpec(rest, spec, res, where);
  input.stageName ??= genName('s');
  const patches: Patch[] = [];
  if (ClientCertificateId !== undefined) patches.push({ op: 'replace', path: '/clientCertificateId', value: str(ClientCertificateId, res, `${where}.ClientCertificateId`) });
  if (AccessLogSetting !== undefined) patches.push(...accessLogPatches(AccessLogSetting, res, `${where}.AccessLogSetting`));
  if (MethodSettings !== undefined) patches.push(...methodSettingPatches(MethodSettings, res, `${where}.MethodSettings`));
  return { id, type: STAGE, judged: true, input, patches };
}

/** StageDescription の項目のうち、全体（/*\/*）のメソッド設定になるもの。 */
const STAGE_DESCRIPTION_SETTINGS = Object.keys(METHOD_SETTING);

function mapDeployment(id: string, p: Record<string, any>, res: Resources, where: string): Step {
  const spec: Spec = {
    RestApiId: ['restApiId', S], Description: ['description', S], StageName: ['stageName', S], DeploymentCanarySettings: ['canarySettings', CANARY_DEPLOYMENT],
  };
  only(p, [...Object.keys(spec), 'StageDescription'], where);
  const { StageDescription, ...rest } = p;
  const input = mapSpec(rest, spec, res, where);
  const patches: Patch[] = [];
  if (StageDescription !== undefined) {
    const ws = `${where}.StageDescription`;
    if (!isObj(StageDescription)) throw new MapperError(`${ws}: not an object`);
    if (input.stageName === undefined) throw new MapperError(`${ws}: StageDescription without StageName is not mapped`);
    const created: Spec = {
      Description: ['stageDescription', S], CacheClusterEnabled: ['cacheClusterEnabled', B], CacheClusterSize: ['cacheClusterSize', S],
      Variables: ['variables', M(S)], TracingEnabled: ['tracingEnabled', B],
    };
    only(StageDescription, [...Object.keys(created), ...STAGE_DESCRIPTION_SETTINGS, 'MethodSettings', 'AccessLogSetting', 'ClientCertificateId'], ws);
    const { MethodSettings, AccessLogSetting, ClientCertificateId, ...sd } = StageDescription;
    const top: Record<string, unknown> = {};
    for (const k of STAGE_DESCRIPTION_SETTINGS) if (sd[k] !== undefined) { top[k] = sd[k]; delete sd[k]; }
    Object.assign(input, mapSpec(sd, created, res, ws));
    if (ClientCertificateId !== undefined) patches.push({ op: 'replace', path: '/clientCertificateId', value: str(ClientCertificateId, res, `${ws}.ClientCertificateId`) });
    if (AccessLogSetting !== undefined) patches.push(...accessLogPatches(AccessLogSetting, res, `${ws}.AccessLogSetting`));
    if (Object.keys(top).length) patches.push(...methodSettingPatches([{ ResourcePath: '/*', HttpMethod: '*', ...top }], res, ws));
    if (MethodSettings !== undefined) patches.push(...methodSettingPatches(MethodSettings, res, `${ws}.MethodSettings`));
  }
  return { id, type: DEPLOYMENT, judged: true, input, patches };
}

function mapJudged(id: string, type: string, p: Record<string, any>, res: Resources): Step {
  const where = `${id}.Properties`;
  if (type === REST_API && (p.Body !== undefined || p.BodyS3Location !== undefined)) {
    if (p.BodyS3Location !== undefined) throw new MapperError(`${where}.BodyS3Location: reading the definition from S3 is not mapped`);
    only(p, ['Body', 'Name', 'FailOnWarnings', 'Parameters'], where);
    const input: Record<string, unknown> = { body: J(p.Body, res, `${where}.Body`) };
    if (p.FailOnWarnings !== undefined) input.failOnWarnings = bool(p.FailOnWarnings, `${where}.FailOnWarnings`);
    if (p.Parameters !== undefined) input.parameters = M(S)(p.Parameters, res, `${where}.Parameters`);
    return { id, type, judged: true, input, importApi: { name: p.Name === undefined ? undefined : str(p.Name, res, `${where}.Name`) } };
  }
  if (type === METHOD) return mapMethod(id, p, res, where);
  if (type === STAGE) return mapStage(id, p, res, where);
  if (type === DEPLOYMENT) return mapDeployment(id, p, res, where);
  const input = mapSpec(p, SPEC[type], res, where);
  // CloudFormation が名前を生成するもの（Model の名前は英数字だけ）
  if (type === MODEL) input.name ??= genName('M');
  if (type === USAGE_PLAN) input.name ??= genName('cdkpf-up-');
  if (type === API_KEY) input.name ??= genName('cdkpf-key-');
  return { id, type, judged: true, input };
}

function mapPrereq(id: string, type: string, p: Record<string, any>, res: Resources): Step {
  const where = `${id}.Properties`;
  if (STAND_INS[type]) {
    only(p, STAND_INS[type], where);
    const input: Record<string, unknown> = {};
    // 名前を決めるプロパティだけを読む（ほかは送らない）
    for (const k of ['DeliveryStreamName', 'LogGroupName', 'BucketName', 'UserPoolName', 'Name']) if (p[k] !== undefined) input[k] = str(p[k], res, `${where}.${k}`);
    return { id, type, judged: false, standIn: true, input };
  }
  if (type === ROLE) {
    // ロールは接続ごとに 1 つを共有する（実行ロールの中身は API Gateway の作成呼び出しの判定に関わらない）。中身は読むだけ。
    only(p, ['AssumeRolePolicyDocument', 'ManagedPolicyArns', 'Policies', 'Path', 'Description', 'RoleName'], where);
    return { id, type, judged: false, input: {} };
  }
  if (type === FUNCTION) {
    only(p, ['Runtime', 'Handler', 'Role', 'Code', 'Timeout', 'MemorySize'], where);
    if (!isObj(p.Code) || typeof p.Code.ZipFile !== 'string') throw new MapperError(`${where}.Code: only an inline ZipFile is mapped`);
    only(p.Code, ['ZipFile'], `${where}.Code`);
    const runtime = str(p.Runtime, res, `${where}.Runtime`);
    if (!runtime.startsWith('python')) throw new MapperError(`${where}.Runtime: only python runtimes are mapped (index.py)`);
    if (!/^<<att:[^.]+\.Arn>>$/.test(str(p.Role, res, `${where}.Role`))) throw new MapperError(`${where}.Role: only a role of this template is mapped`);
    return { id, type, judged: false, input: { Runtime: runtime, Handler: str(p.Handler, res, `${where}.Handler`), Code: p.Code.ZipFile } };
  }
  only(p, ['FunctionName', 'Action', 'Principal', 'SourceArn', 'SourceAccount'], where);
  const input: Record<string, unknown> = {};
  for (const k of ['FunctionName', 'Action', 'Principal', 'SourceArn', 'SourceAccount']) if (p[k] !== undefined) input[k] = str(p[k], res, `${where}.${k}`);
  return { id, type, judged: false, input };
}

/** テンプレート -> 送る順の手順。 */
export function toApiInput(template: any): Step[] {
  if (!isObj(template)) throw new MapperError('template is not an object');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources'], 'template');
  const res: Resources = isObj(template.Resources) ? template.Resources : {};
  const others = Object.keys(res).filter((k) => !TYPES.includes(res[k]?.Type));
  if (others.length) throw new MapperError(`resources not mapped: ${others.map((k) => `${k} (${res[k]?.Type})`).join(', ')}`);
  if (!Object.values(res).some((r: any) => JUDGED.includes(r.Type))) throw new MapperError('no AWS::ApiGateway resource in the template');
  return order(res).map((id): Step => {
    const r = res[id];
    only(r, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], id);
    const p = r.Properties ?? {};
    if (!isObj(p)) throw new MapperError(`${id}.Properties: not an object`);
    return JUDGED.includes(r.Type) ? mapJudged(id, r.Type, p, res) : mapPrereq(id, r.Type, p, res);
  });
}

// ---------------------------------------------------------------- emulator call

interface Clients { api: gw.APIGatewayClient; lambda: LambdaClient; iam: IAMClient; sts: STSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      api: new gw.APIGatewayClient(clientConfig(conn)),
      lambda: new LambdaClient(clientConfig(conn)),
      iam: new IAMClient(clientConfig(conn)),
      sts: new STSClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

const ROLE_NAME = 'cdkpf-apigw-exec';
interface Shared { account: string }
const shared = new WeakMap<EmulatorConnection, Promise<Shared>>();
function setup(conn: EmulatorConnection): Promise<Shared> {
  let a = shared.get(conn);
  if (!a) {
    a = (async () => {
      const c = clients(conn);
      const account = (await c.sts.send(new GetCallerIdentityCommand({}))).Account!;
      await c.iam.send(new CreateRoleCommand({
        RoleName: ROLE_NAME,
        AssumeRolePolicyDocument: JSON.stringify({
          Version: '2012-10-17',
          Statement: [{ Effect: 'Allow', Principal: { Service: ['lambda.amazonaws.com', 'apigateway.amazonaws.com'] }, Action: 'sts:AssumeRole' }],
        }),
      })).catch((e) => { if (!/EntityAlreadyExists/.test(String(e?.name ?? ''))) throw e; });
      return { account };
    })().catch((e) => { shared.delete(conn); throw e; });
    shared.set(conn, a);
  }
  return a;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rand = () => randomBytes(6).toString('hex');
const hex = (n: number) => randomBytes(Math.ceil(n / 2)).toString('hex').slice(0, n);
const CERT_ID = '11111111-2222-3333-4444-555555555555';

interface Made { refs: Record<string, string>; atts: Record<string, string> }

function substitute(s: string, conn: EmulatorConnection, sh: Shared, made: Made): string {
  return s.replace(TOKEN_RE, (m: string, kind: string, arg: string) => {
    if (kind === 'account') return sh.account;
    if (kind === 'region') return conn.region;
    if (kind === 'cert') return `arn:aws:acm:${conn.region}:${sh.account}:certificate/${CERT_ID}`;
    if (kind === 'ref') return made.refs[arg] ?? m;
    return made.atts[arg] ?? m;
  });
}

function subst(v: unknown, conn: EmulatorConnection, sh: Shared, made: Made): any {
  if (typeof v === 'string') return substitute(v, conn, sh, made);
  if (Array.isArray(v)) return v.map((x) => subst(x, conn, sh, made));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [substitute(k, conn, sh, made), subst(x, conn, sh, made)]));
  return v;
}

/** 代役の Ref / GetAtt の値（形だけ。エミュレータはこれらを引かない）。 */
function standIn(s: Step, conn: EmulatorConnection, sh: Shared, made: Made): void {
  const r = conn.region; const a = sh.account; const i = s.input;
  const set = (ref: string, atts: Record<string, string> = {}) => {
    made.refs[s.id] = ref;
    for (const [k, v] of Object.entries(atts)) made.atts[`${s.id}.${k}`] = v;
  };
  switch (s.type) {
    case 'AWS::EC2::VPC': return set(`vpc-${hex(17)}`);
    case 'AWS::EC2::Subnet': return set(`subnet-${hex(17)}`);
    case 'AWS::EC2::VPCEndpoint': return set(`vpce-${hex(17)}`);
    case 'AWS::ElasticLoadBalancingV2::LoadBalancer': {
      const arn = `arn:aws:elasticloadbalancing:${r}:${a}:loadbalancer/net/${i.Name ?? `cdkpf-${hex(8)}`}/${hex(16)}`;
      return set(arn, { LoadBalancerArn: arn });
    }
    case 'AWS::S3::Bucket': { const n = i.BucketName ?? `cdkpf-${rand()}`; return set(n, { Arn: `arn:aws:s3:::${n}` }); }
    case 'AWS::KinesisFirehose::DeliveryStream': {
      const n = i.DeliveryStreamName ?? `${STACK_NAME}-${s.id}-${rand()}`;
      return set(n, { Arn: `arn:aws:firehose:${r}:${a}:deliverystream/${n}` });
    }
    case 'AWS::Logs::LogGroup': {
      const n = i.LogGroupName ?? `${STACK_NAME}-${s.id}-${rand()}`;
      return set(n, { Arn: `arn:aws:logs:${r}:${a}:log-group:${n}:*` });
    }
    default: {
      const id = `${r}_${hex(9)}`;
      return set(id, {
        Arn: `arn:aws:cognito-idp:${r}:${a}:userpool/${id}`, UserPoolId: id,
        ProviderName: `cognito-idp.${r}.amazonaws.com/${id}`, ProviderURL: `https://cognito-idp.${r}.amazonaws.com/${id}`,
      });
    }
  }
}

const parse = (s: unknown): unknown => { try { return JSON.parse(String(s)); } catch { return s; } };
const strip = ({ $metadata: _m, ...v }: Record<string, any>) => v;

/** 往復比較用の正規化（送る入力は変えない）。送った経路の ID は Get の本文に戻らないので外し、JSON 文字列は JSON として比べる。 */
export function roundTripView(type: string, input: Record<string, any>): Record<string, any> {
  const v = clone(input);
  delete v.restApiId;
  if (type === METHOD) delete v.resourceId;
  if (type === USAGE_PLAN_KEY) { delete v.usagePlanId; v.id = v.keyId; delete v.keyId; v.type = v.keyType; delete v.keyType; }
  if (type === REST_API && typeof v.policy === 'string') v.policy = parse(v.policy);
  if (type === MODEL && typeof v.schema === 'string') v.schema = parse(v.schema);
  if (type === DOC_PART && typeof v.properties === 'string') v.properties = parse(v.properties);
  if (type === API_KEY && Array.isArray(v.stageKeys)) v.stageKeys = v.stageKeys.map((k: any) => `${k.restApiId}/${k.stageName}`);
  if (type === DEPLOYMENT) { delete v.stageName; delete v.stageDescription; delete v.cacheClusterEnabled; delete v.cacheClusterSize; delete v.variables; delete v.canarySettings; delete v.tracingEnabled; }
  return v;
}
export function returnedView(type: string, got: Record<string, any>): Record<string, any> {
  const v = strip(got);
  // API Gateway は方針の execute-api:/... を自分の ARN に展開して返す（AWS も同じ）ので、短い形に戻して比べる
  if (type === REST_API && typeof v.policy === 'string') {
    v.policy = parse(v.policy.replace(/\\"/g, '"').replace(/arn:aws:execute-api:[^:"]+:[^:"]+:[^/"]+\//g, 'execute-api:/'));
  }
  if (type === MODEL && typeof v.schema === 'string') v.schema = parse(v.schema);
  if (type === DOC_PART && typeof v.properties === 'string') v.properties = parse(v.properties);
  return v;
}

/** パッチ操作から、GetStage に戻るはずの形（methodSettings / accessLogSettings / clientCertificateId）。 */
export function patchedView(patches: readonly Patch[]): Record<string, any> {
  const out: Record<string, any> = {};
  for (const p of patches) {
    if (p.path === '/clientCertificateId') { out.clientCertificateId = p.value; continue; }
    const al = /^\/accessLogSettings\/(destinationArn|format)$/.exec(p.path);
    if (al) { (out.accessLogSettings ??= {})[al[1]] = p.value; continue; }
    const ms = Object.values(METHOD_SETTING).find(([suffix]) => p.path.endsWith(`/${suffix}`));
    if (!ms) continue;
    const key = p.path.slice(0, -(ms[0].length + 1)).replace(/^\//, '');
    const val = ms[2] === B ? p.value === 'true' : ms[2] === N ? Number(p.value) : p.value;
    ((out.methodSettings ??= {})[key] ??= {})[ms[1]] = val;
  }
  return out;
}

type Ctx = { c: gw.APIGatewayClient; cleanup: (() => Promise<unknown>)[]; made: Made; s: Step };

/** 主の呼び出し: 作成して Ref の値・属性を返し、後片付けを積む。 */
async function create({ c, cleanup, made, s }: Ctx, input: any): Promise<any> {
  const id = s.id;
  switch (s.type) {
    case REST_API: {
      const out = s.importApi
        ? await c.send(new gw.ImportRestApiCommand({ ...input, body: new TextEncoder().encode(input.body) }))
        : await c.send(new gw.CreateRestApiCommand(input));
      cleanup.push(() => c.send(new gw.DeleteRestApiCommand({ restApiId: out.id })));
      made.refs[id] = out.id!;
      made.atts[`${id}.RestApiId`] = out.id!;
      made.atts[`${id}.RootResourceId`] = out.rootResourceId ?? '';
      if (!out.rootResourceId) {
        const rs = await c.send(new gw.GetResourcesCommand({ restApiId: out.id }));
        made.atts[`${id}.RootResourceId`] = rs.items?.find((x) => x.path === '/')?.id ?? '';
      }
      if (s.importApi?.name !== undefined) {
        await c.send(new gw.UpdateRestApiCommand({ restApiId: out.id, patchOperations: [{ op: 'replace', path: '/name', value: s.importApi.name }] }));
      }
      return out;
    }
    case RESOURCE: {
      const out = await c.send(new gw.CreateResourceCommand(input));
      made.refs[id] = out.id!; made.atts[`${id}.ResourceId`] = out.id!;
      return out;
    }
    case METHOD: return c.send(new gw.PutMethodCommand(input));
    case DEPLOYMENT: {
      const out = await c.send(new gw.CreateDeploymentCommand(input));
      made.refs[id] = out.id!; made.atts[`${id}.DeploymentId`] = out.id!;
      return out;
    }
    case STAGE: {
      const out = await c.send(new gw.CreateStageCommand(input as any));
      made.refs[id] = out.stageName!;
      return out;
    }
    case AUTHORIZER: {
      const out = await c.send(new gw.CreateAuthorizerCommand(input));
      made.refs[id] = out.id!; made.atts[`${id}.AuthorizerId`] = out.id!;
      return out;
    }
    case MODEL: {
      const out = await c.send(new gw.CreateModelCommand(input));
      made.refs[id] = out.name!;
      return out;
    }
    case VALIDATOR: {
      const out = await c.send(new gw.CreateRequestValidatorCommand(input));
      made.refs[id] = out.id!; made.atts[`${id}.RequestValidatorId`] = out.id!;
      return out;
    }
    case GATEWAY_RESPONSE: return c.send(new gw.PutGatewayResponseCommand(input));
    case USAGE_PLAN: {
      const out = await c.send(new gw.CreateUsagePlanCommand(input));
      cleanup.push(() => c.send(new gw.DeleteUsagePlanCommand({ usagePlanId: out.id })));
      made.refs[id] = out.id!; made.atts[`${id}.Id`] = out.id!;
      return out;
    }
    case API_KEY: {
      const out = await c.send(new gw.CreateApiKeyCommand(input));
      cleanup.push(() => c.send(new gw.DeleteApiKeyCommand({ apiKey: out.id })));
      made.refs[id] = out.id!; made.atts[`${id}.APIKeyId`] = out.id!;
      return out;
    }
    case USAGE_PLAN_KEY: {
      const out = await c.send(new gw.CreateUsagePlanKeyCommand(input));
      cleanup.push(() => c.send(new gw.DeleteUsagePlanKeyCommand({ usagePlanId: input.usagePlanId, keyId: out.id })));
      return out;
    }
    case DOC_PART: {
      const out = await c.send(new gw.CreateDocumentationPartCommand(input));
      made.refs[id] = out.id!; made.atts[`${id}.DocumentationPartId`] = out.id!;
      return out;
    }
    case DOMAIN: {
      // 固定のドメイン名は前の呼び出しの残りを消しておく（名前は判定対象なので変えない）
      await c.send(new gw.DeleteDomainNameCommand({ domainName: input.domainName })).catch(() => undefined);
      const out = await c.send(new gw.CreateDomainNameCommand(input));
      cleanup.push(() => c.send(new gw.DeleteDomainNameCommand({ domainName: out.domainName })));
      made.refs[id] = out.domainName!;
      Object.assign(made.atts, {
        [`${id}.DistributionDomainName`]: out.distributionDomainName ?? '', [`${id}.DistributionHostedZoneId`]: out.distributionHostedZoneId ?? '',
        [`${id}.RegionalDomainName`]: out.regionalDomainName ?? '', [`${id}.RegionalHostedZoneId`]: out.regionalHostedZoneId ?? '',
        [`${id}.DomainNameArn`]: out.domainNameArn ?? '',
      });
      return out;
    }
    default: {
      const out = await c.send(new gw.CreateVpcLinkCommand(input));
      cleanup.push(() => c.send(new gw.DeleteVpcLinkCommand({ vpcLinkId: out.id })));
      made.refs[id] = out.id!; made.atts[`${id}.VpcLinkId`] = out.id!;
      return out;
    }
  }
}

/** 読み戻し（Get）。Method は PutMethod の入力に合わせた形で返す。 */
async function readBack(c: gw.APIGatewayClient, s: Step, out: any, input: any): Promise<Record<string, any>> {
  const r = input.restApiId;
  switch (s.type) {
    case REST_API: return c.send(new gw.GetRestApiCommand({ restApiId: out.id }));
    case RESOURCE: return c.send(new gw.GetResourceCommand({ restApiId: r, resourceId: out.id }));
    case METHOD: return c.send(new gw.GetMethodCommand({ restApiId: r, resourceId: input.resourceId, httpMethod: input.httpMethod }));
    case DEPLOYMENT: return c.send(new gw.GetDeploymentCommand({ restApiId: r, deploymentId: out.id }));
    case STAGE: return c.send(new gw.GetStageCommand({ restApiId: r, stageName: out.stageName }));
    case AUTHORIZER: return c.send(new gw.GetAuthorizerCommand({ restApiId: r, authorizerId: out.id }));
    case MODEL: return c.send(new gw.GetModelCommand({ restApiId: r, modelName: out.name }));
    case VALIDATOR: return c.send(new gw.GetRequestValidatorCommand({ restApiId: r, requestValidatorId: out.id }));
    case GATEWAY_RESPONSE: return c.send(new gw.GetGatewayResponseCommand({ restApiId: r, responseType: input.responseType }));
    case USAGE_PLAN: return c.send(new gw.GetUsagePlanCommand({ usagePlanId: out.id }));
    case API_KEY: return c.send(new gw.GetApiKeyCommand({ apiKey: out.id, includeValue: true }));
    case USAGE_PLAN_KEY: return c.send(new gw.GetUsagePlanKeyCommand({ usagePlanId: input.usagePlanId, keyId: out.id }));
    case DOC_PART: return c.send(new gw.GetDocumentationPartCommand({ restApiId: r, documentationPartId: out.id }));
    case DOMAIN: return c.send(new gw.GetDomainNameCommand({ domainName: out.domainName }));
    default: return c.send(new gw.GetVpcLinkCommand({ vpcLinkId: out.id }));
  }
}

/** Method の読み戻しを、送った 4 種類の入力と比べる。 */
function methodMismatches(s: Step, input: any, got: Record<string, any>, sent: { mr: any[]; integ?: any; ir: any[] }): string[] {
  const out = subsetMismatches(canonicalJson(roundTripView(METHOD, input)), canonicalJson(strip(got)), `${s.id}.`);
  for (const m of sent.mr) out.push(...subsetMismatches(canonicalJson(m), canonicalJson(got.methodResponses?.[m.statusCode] ?? {}), `${s.id}.methodResponses.${m.statusCode}.`));
  if (sent.integ) {
    const { restApiId: _r, resourceId: _i, httpMethod: _h, integrationHttpMethod, ...i } = sent.integ;
    // GetMethod の methodIntegration は統合先のメソッドを httpMethod と呼ぶ
    if (integrationHttpMethod !== undefined) i.httpMethod = integrationHttpMethod;
    out.push(...subsetMismatches(canonicalJson(i), canonicalJson(got.methodIntegration ?? {}), `${s.id}.methodIntegration.`));
  }
  for (const m of sent.ir) out.push(...subsetMismatches(canonicalJson(m), canonicalJson(got.methodIntegration?.integrationResponses?.[m.statusCode] ?? {}), `${s.id}.integrationResponses.${m.statusCode}.`));
  return out;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let steps: Step[];
  try {
    steps = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { api: c, lambda } = clients(conn);
  const inconclusive = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  let sh: Shared;
  try {
    sh = await setup(conn);
  } catch (e) {
    return inconclusive('account', e);
  }
  const made: Made = { refs: {}, atts: {} };
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  /** 判定する呼び出し 1 つ。拒否なら EmulatorOutcome、受理なら結果。 */
  const judged = async <T>(stage: string, f: () => Promise<T>): Promise<{ ok: T } | { fail: EmulatorOutcome }> => {
    try {
      return { ok: await f() };
    } catch (e) {
      const se = serviceError(e);
      if (!se) return { fail: inconclusive(stage, e) };
      if (se.status === 501 || se.code === 'NotImplemented') return { fail: { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message } };
      return { fail: { outcome: 'rejected', errorCode: se.code, errorMessage: se.message, stage } };
    }
  };
  try {
    for (const s of steps) {
      if (s.standIn) { standIn(s, conn, sh, made); continue; }
      const input: Record<string, any> = subst(s.input, conn, sh, made);
      if (s.type === ROLE) {
        made.atts[`${s.id}.Arn`] = `arn:aws:iam::${sh.account}:role/${ROLE_NAME}`;
        continue;
      }
      if (s.type === FUNCTION) {
        const name = `cdkpf-gw-${rand()}-${s.id}`.slice(0, 64);
        try {
          const r = await lambda.send(new CreateFunctionCommand({
            FunctionName: name, Runtime: input.Runtime, Handler: input.Handler,
            Role: `arn:aws:iam::${sh.account}:role/${ROLE_NAME}`, Code: { ZipFile: zipOne('index.py', input.Code) },
          }));
          cleanup.push(() => lambda.send(new DeleteFunctionCommand({ FunctionName: name })));
          made.refs[s.id] = name;
          made.atts[`${s.id}.Arn`] = r.FunctionArn!;
          for (let i = 0; i < 20; i++) {
            if ((await lambda.send(new GetFunctionCommand({ FunctionName: name }))).Configuration?.State === 'Active') break;
            await sleep(250);
          }
        } catch (e) {
          return inconclusive(`${s.id} create-function`, e);
        }
        continue;
      }
      if (s.type === PERMISSION) {
        try {
          await lambda.send(new AddPermissionCommand({ StatementId: `cdkpf-${s.id}`, ...(input as any) }));
        } catch (e) {
          return inconclusive(`${s.id} add-permission`, e);
        }
        continue;
      }
      // ---- 判定するリソース
      const short = s.type.slice(G.length);
      const r = await judged(`${s.id} ${s.importApi ? 'ImportRestApi' : short}`, () => create({ c, cleanup, made, s }, input));
      if ('fail' in r) return r.fail;
      const out: any = r.ok;
      const sent = { mr: [] as any[], integ: undefined as any, ir: [] as any[] };
      if (s.type === METHOD) {
        const at = { restApiId: input.restApiId, resourceId: input.resourceId, httpMethod: input.httpMethod };
        for (const m of subst(s.methodResponses ?? [], conn, sh, made) as any[]) {
          const x = await judged(`${s.id} PutMethodResponse`, () => c.send(new gw.PutMethodResponseCommand({ ...at, ...m })));
          if ('fail' in x) return x.fail;
          sent.mr.push(m);
        }
        if (s.integration) {
          const integ = { ...at, ...subst(s.integration, conn, sh, made) };
          const x = await judged(`${s.id} PutIntegration`, () => c.send(new gw.PutIntegrationCommand(integ)));
          if ('fail' in x) return x.fail;
          sent.integ = integ;
          for (const m of subst(s.integrationResponses ?? [], conn, sh, made) as any[]) {
            const y = await judged(`${s.id} PutIntegrationResponse`, () => c.send(new gw.PutIntegrationResponseCommand({ ...at, ...m })));
            if ('fail' in y) return y.fail;
            sent.ir.push(m);
          }
        }
      }
      const patches: Patch[] = subst(s.patches ?? [], conn, sh, made);
      if (patches.length) {
        const stageName = s.type === STAGE ? out.stageName : input.stageName;
        const x = await judged(`${s.id} UpdateStage`, () => c.send(new gw.UpdateStageCommand({ restApiId: input.restApiId, stageName, patchOperations: patches })));
        if ('fail' in x) return x.fail;
      }
      if (s.importApi) continue; // 定義から作られた API の形は入力と比べられない
      let got: Record<string, any>;
      try {
        got = await readBack(c, s, out, input);
      } catch (e) {
        return inconclusive(`${s.id} get`, e);
      }
      if (s.type === METHOD) { mismatches.push(...methodMismatches(s, input, got, sent)); continue; }
      const expected = roundTripView(s.type, input);
      if (s.type === STAGE) Object.assign(expected, patchedView(patches));
      mismatches.push(...subsetMismatches(canonicalJson(expected), canonicalJson(returnedView(s.type, got)), `${s.id}.`));
      if (s.type === DEPLOYMENT && input.stageName !== undefined) {
        // StageName 付きのデプロイが作ったステージも読み戻す
        try {
          const st = await c.send(new gw.GetStageCommand({ restApiId: input.restApiId, stageName: input.stageName }));
          const want: Record<string, any> = { deploymentId: out.id, ...patchedView(patches) };
          for (const k of ['cacheClusterEnabled', 'cacheClusterSize', 'variables', 'tracingEnabled']) if (input[k] !== undefined) want[k] = input[k];
          if (input.stageDescription !== undefined) want.description = input.stageDescription;
          mismatches.push(...subsetMismatches(canonicalJson(want), canonicalJson(strip(st)), `${s.id}.stage.`));
        } catch (e) {
          return inconclusive(`${s.id} get-stage`, e);
        }
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 種類が type のリソースの論理 ID（論理 ID 順）。 */
const idsOf = (template: any, type: string): string[] => Object.keys(template?.Resources ?? {}).filter((k) => template.Resources[k]?.Type === type).sort();

export function withProps(template: any, id: string, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
const sub = (s: string) => ({ 'Fn::Sub': s });
const INVOKE_ARN = sub('arn:aws:apigateway:${AWS::Region}:lambda:path/2015-03-31/functions/arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:f/invocations');
const FN_ARN = sub('arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:f');
const ROLE_ARN = sub('arn:aws:iam::${AWS::AccountId}:role/r');
const LOG_ARN = sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x');
const CERT_ARN = sub(`arn:aws:acm:\${AWS::Region}:\${AWS::AccountId}:certificate/${CERT_ID}`);
const a = (n: number) => 'a'.repeat(n);
const MOCK_TEMPLATES = { 'application/json': '{"statusCode": 200}' };

/** リソースタイプ -> プロパティ -> 置き換える値（値域の代表、境界の両側、形の崩れ）。 */
export const VALUES: Record<string, Record<string, unknown[]>> = {
  [REST_API]: {
    Name: ['a', '', ' ', a(255), a(256), 'テスト', 'a/b'],
    Description: ['', a(1024), a(1025)],
    MinimumCompressionSize: [-1, 0, 10485760, 10485761],
    ApiKeySourceType: ['HEADER', 'AUTHORIZER', 'header', 'BAD'],
    BinaryMediaTypes: [['image/png'], ['*/*'], ['bad'], [''], ['image~1png']],
    EndpointConfiguration: [
      { Types: ['EDGE'] }, { Types: ['REGIONAL'] }, { Types: ['PRIVATE'] }, { Types: ['regional'] }, { Types: [] }, { Types: ['EDGE', 'REGIONAL'] },
      { Types: ['REGIONAL'], IpAddressType: 'dualstack' }, { Types: ['PRIVATE'], IpAddressType: 'ipv4' }, { Types: ['REGIONAL'], IpAddressType: 'bad' },
      { Types: ['REGIONAL'], VpcEndpointIds: ['vpce-0123456789abcdef0'] }, { Types: ['PRIVATE'], VpcEndpointIds: ['vpce-0123456789abcdef0'] },
      { Types: ['PRIVATE'], VpcEndpointIds: ['bad'] }, {},
    ],
    Policy: [
      { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: 'execute-api:Invoke', Resource: 'execute-api:/*' }] },
      { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: 'nobody' }, Action: 'execute-api:Invoke', Resource: 'execute-api:/*' }] },
      { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'execute-api:Invoke', Resource: 'execute-api:/*' }] },
      { Version: '2012-10-17', Statement: [{ Effect: 'Maybe', Principal: '*', Action: 'execute-api:Invoke', Resource: 'execute-api:/*' }] },
      { Version: '2012-10-17', Statement: [] }, {}, 'not json',
    ],
    DisableExecuteApiEndpoint: [true, false],
    Version: ['1', ''],
    SecurityPolicy: ['TLS_1_0', 'TLS_1_2', 'SecurityPolicy_TLS13_1_3_2025_09', 'bad'],
    EndpointAccessMode: ['BASIC', 'STRICT', 'bad'],
    Tags: [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:x', Value: 'v' }], [{ Key: '', Value: 'v' }], [{ Key: a(129), Value: 'v' }], [{ Key: 'k', Value: a(257) }]],
  },
  [RESOURCE]: {
    PathPart: ['a', '{a}', '{proxy+}', '{a+}', 'a+', 'a b', 'a/b', '', 'a.b-c_d:e', '{a', 'a}', '{}', '*', a(1024), 'テスト'],
  },
  [METHOD]: {
    HttpMethod: ['GET', 'POST', 'ANY', 'get', 'FOO', '', 'OPTIONS', 'HEAD', 'PATCH', 'DELETE', 'PUT', 'CONNECT', 'TRACE'],
    AuthorizationType: ['NONE', 'AWS_IAM', 'CUSTOM', 'COGNITO_USER_POOLS', 'none', 'JWT', ''],
    AuthorizerId: ['abc', ''],
    AuthorizationScopes: [[], ['a'], [a(300)]],
    ApiKeyRequired: [true, false],
    OperationName: ['op', ''],
    RequestParameters: [{}, { 'method.request.querystring.q': true }, { 'method.request.header.x': false }, { 'method.request.path.p': true },
      { 'method.request.multivaluequerystring.q': true }, { 'method.request.multivalueheader.x': true }, { 'method.request.body.x': true },
      { 'method.request.querystring.': true }, { 'method.request.foo.bar': true }, { bad: true }, { 'method.request.querystring.a b': true }],
    RequestModels: [{ 'application/json': 'Empty' }, { 'application/json': 'NoSuch' }, {}],
    RequestValidatorId: ['abc'],
    Integration: [
      { Type: 'MOCK' }, { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES }, { Type: 'mock' }, { Type: 'BAD' },
      { Type: 'HTTP', IntegrationHttpMethod: 'GET', Uri: 'https://example.com' }, { Type: 'HTTP', IntegrationHttpMethod: 'GET', Uri: 'example.com' },
      { Type: 'HTTP', IntegrationHttpMethod: 'GET', Uri: 'ftp://example.com' }, { Type: 'HTTP', Uri: 'https://example.com' },
      { Type: 'HTTP', IntegrationHttpMethod: 'GET' }, { Type: 'HTTP_PROXY', IntegrationHttpMethod: 'ANY', Uri: 'https://example.com/{proxy}' },
      { Type: 'HTTP_PROXY', IntegrationHttpMethod: 'FOO', Uri: 'https://example.com' }, { Type: 'HTTP_PROXY', IntegrationHttpMethod: '', Uri: 'https://example.com' },
      { Type: 'AWS_PROXY', IntegrationHttpMethod: 'POST', Uri: INVOKE_ARN }, { Type: 'AWS_PROXY', IntegrationHttpMethod: 'POST', Uri: FN_ARN },
      { Type: 'AWS_PROXY', IntegrationHttpMethod: 'POST', Uri: 'https://example.com' }, { Type: 'AWS', IntegrationHttpMethod: 'POST', Uri: sub('arn:aws:apigateway:${AWS::Region}:sqs:action/SendMessage') },
      { Type: 'AWS', IntegrationHttpMethod: 'POST', Uri: sub('arn:aws:apigateway:${AWS::Region}:sqs:SendMessage') },
      { Type: 'AWS', IntegrationHttpMethod: 'POST', Uri: sub('arn:aws:apigateway:${AWS::Region}:s3:path/b/k') },
      { Type: 'MOCK', Credentials: ROLE_ARN }, { Type: 'MOCK', Credentials: 'bad' }, { Type: 'MOCK', Credentials: 'arn:aws:iam::*:user/*' },
      { Type: 'MOCK', TimeoutInMillis: 49 }, { Type: 'MOCK', TimeoutInMillis: 50 }, { Type: 'MOCK', TimeoutInMillis: 29000 }, { Type: 'MOCK', TimeoutInMillis: 29001 },
      { Type: 'MOCK', TimeoutInMillis: 300000 }, { Type: 'MOCK', TimeoutInMillis: 300001 },
      { Type: 'MOCK', PassthroughBehavior: 'NEVER' }, { Type: 'MOCK', PassthroughBehavior: 'WHEN_NO_TEMPLATES' }, { Type: 'MOCK', PassthroughBehavior: 'bad' },
      { Type: 'MOCK', ContentHandling: 'CONVERT_TO_TEXT' }, { Type: 'MOCK', ContentHandling: 'bad' },
      { Type: 'MOCK', CacheKeyParameters: ['method.request.querystring.q'] }, { Type: 'MOCK', CacheKeyParameters: ['bad'] },
      { Type: 'MOCK', CacheNamespace: 'ns' },
      { Type: 'MOCK', RequestParameters: { 'integration.request.header.x': "'y'" } }, { Type: 'MOCK', RequestParameters: { 'integration.request.header.x': 'y' } },
      { Type: 'MOCK', RequestParameters: { 'integration.request.header.x': 'method.request.header.nosuch' } }, { Type: 'MOCK', RequestParameters: { bad: "'y'" } },
      { Type: 'MOCK', RequestParameters: { 'integration.request.querystring.x': 'context.requestId' } }, { Type: 'MOCK', RequestParameters: { 'integration.request.header.x': 'stageVariables.v' } },
      { Type: 'HTTP_PROXY', IntegrationHttpMethod: 'GET', Uri: 'https://example.com', ConnectionType: 'VPC_LINK' },
      { Type: 'HTTP_PROXY', IntegrationHttpMethod: 'GET', Uri: 'https://example.com', ConnectionType: 'VPC_LINK', ConnectionId: '${stageVariables.vl}' },
      { Type: 'HTTP_PROXY', IntegrationHttpMethod: 'GET', Uri: 'https://example.com', ConnectionType: 'INTERNET', ConnectionId: 'abc' },
      { Type: 'HTTP_PROXY', IntegrationHttpMethod: 'GET', Uri: 'https://example.com', ConnectionType: 'bad' },
      { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES, IntegrationResponses: [{ StatusCode: '200' }] },
      { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES, IntegrationResponses: [{ StatusCode: '99' }] },
      { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES, IntegrationResponses: [{ StatusCode: 'abc' }] },
      { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES, IntegrationResponses: [{ StatusCode: '200', SelectionPattern: '(' }] },
      { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES, IntegrationResponses: [{ StatusCode: '200', SelectionPattern: '2\\d{2}' }] },
      { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES, IntegrationResponses: [{ StatusCode: '200', ResponseParameters: { 'method.response.header.x': "'y'" } }] },
      { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES, IntegrationResponses: [{ StatusCode: '200', ResponseParameters: { bad: "'y'" } }] },
      { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES, IntegrationResponses: [{ StatusCode: '200' }, { StatusCode: '200' }] },
      { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES, IntegrationResponses: [{ StatusCode: '200' }, { StatusCode: '500' }] },
      { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES, IntegrationResponses: [{ StatusCode: '200', ContentHandling: 'bad' }] },
      { Type: 'MOCK', ResponseTransferMode: 'STREAM' }, { Type: 'MOCK', ResponseTransferMode: 'bad' },
      {},
    ],
    MethodResponses: [[{ StatusCode: '200' }], [{ StatusCode: '99' }], [{ StatusCode: 'abc' }], [{ StatusCode: '200' }, { StatusCode: '200' }],
      [{ StatusCode: '200', ResponseParameters: { 'method.response.header.x': true } }], [{ StatusCode: '200', ResponseParameters: { bad: true } }],
      [{ StatusCode: '200', ResponseModels: { 'application/json': 'Empty' } }], [{ StatusCode: '200', ResponseModels: { 'application/json': 'NoSuch' } }], []],
  },
  [DEPLOYMENT]: {
    StageName: ['prod', 'bad stage', 'a-b', '', a(128), a(129)],
    Description: ['', a(1024), a(1025)],
    DeploymentCanarySettings: [{ PercentTraffic: 10 }, { PercentTraffic: 101 }, { PercentTraffic: -1 }],
  },
  [STAGE]: {
    StageName: ['prod', 'a_b', 'a-b', 'a b', 'a.b', '$default', a(128), a(129), ''],
    Description: ['', a(1024), a(1025)],
    CacheClusterEnabled: [true, false],
    CacheClusterSize: ['0.5', '1.6', '237', '0.6', 'bad'],
    TracingEnabled: [true, false],
    Variables: [{ key1: 'v' }, { 'a-b': 'v' }, { a_b: 'v' }, { key1: 'a b' }, { key1: 'a,b' }, { key1: 'a"b' }, { key1: '' }, { key1: a(512) }, { key1: a(513) },
      { [a(64)]: 'v' }, { [a(65)]: 'v' }, { key1: 'https://example.com/a?b=c&d=e' }, { key1: 'a#b' }],
    AccessLogSetting: [
      { DestinationArn: LOG_ARN, Format: '$context.requestId' }, { DestinationArn: LOG_ARN, Format: '$context.extendedRequestId' },
      { DestinationArn: LOG_ARN, Format: '$context.stage' }, { DestinationArn: LOG_ARN, Format: '' }, { DestinationArn: LOG_ARN },
      { Format: '$context.requestId' }, { DestinationArn: sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x:*'), Format: '$context.requestId' },
      { DestinationArn: sub('arn:aws:firehose:${AWS::Region}:${AWS::AccountId}:deliverystream/amazon-apigateway-x'), Format: '$context.requestId' },
      { DestinationArn: sub('arn:aws:firehose:${AWS::Region}:${AWS::AccountId}:deliverystream/x'), Format: '$context.requestId' },
      { DestinationArn: sub('arn:aws:s3:::x'), Format: '$context.requestId' }, { DestinationArn: 'bad', Format: '$context.requestId' },
      { DestinationArn: sub('arn:aws:logs:eu-west-1:${AWS::AccountId}:log-group:x'), Format: '$context.requestId' }, {},
    ],
    MethodSettings: [
      [{ ResourcePath: '/*', HttpMethod: '*', MetricsEnabled: true }], [{ ResourcePath: '/*', HttpMethod: 'GET', MetricsEnabled: true }],
      [{ ResourcePath: '/*', HttpMethod: 'FOO', MetricsEnabled: true }], [{ ResourcePath: '/*', HttpMethod: 'get', MetricsEnabled: true }],
      [{ ResourcePath: '/', HttpMethod: 'GET', MetricsEnabled: true }], [{ ResourcePath: 'badpath', HttpMethod: 'GET', MetricsEnabled: true }],
      [{ ResourcePath: '/~1a', HttpMethod: 'GET', MetricsEnabled: true }], [{ ResourcePath: '/a', HttpMethod: 'GET', MetricsEnabled: true }],
      [{ ResourcePath: '/*', HttpMethod: '*', LoggingLevel: 'INFO' }], [{ ResourcePath: '/*', HttpMethod: '*', LoggingLevel: 'bad' }],
      [{ ResourcePath: '/*', HttpMethod: '*', CacheTtlInSeconds: 0 }], [{ ResourcePath: '/*', HttpMethod: '*', CacheTtlInSeconds: 3600 }],
      [{ ResourcePath: '/*', HttpMethod: '*', CacheTtlInSeconds: 3601 }], [{ ResourcePath: '/*', HttpMethod: '*', CacheTtlInSeconds: -1 }],
      [{ ResourcePath: '/*', HttpMethod: '*', ThrottlingBurstLimit: -1 }], [{ ResourcePath: '/*', HttpMethod: '*', ThrottlingRateLimit: -1 }],
      [{ ResourcePath: '/*', HttpMethod: '*', ThrottlingBurstLimit: 0, ThrottlingRateLimit: 0 }], [{ ResourcePath: '/*', HttpMethod: '*', CachingEnabled: true }],
      [{ ResourcePath: '/*', HttpMethod: '*', DataTraceEnabled: true }], [{ ResourcePath: '/*', HttpMethod: '*', CacheDataEncrypted: true }], [],
    ],
    CanarySetting: [{ PercentTraffic: 10 }, { PercentTraffic: 101 }, { PercentTraffic: -1 }, { DeploymentId: 'nosuch' }],
    ClientCertificateId: ['nosuch'],
    DocumentationVersion: ['nosuch'],
    Tags: [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:x', Value: 'v' }]],
  },
  [AUTHORIZER]: {
    Type: ['TOKEN', 'REQUEST', 'COGNITO_USER_POOLS', 'token', 'JWT', ''],
    Name: ['a', '', a(128), a(129), 'a b'],
    AuthorizerUri: [INVOKE_ARN, FN_ARN, 'https://example.com', 'bad', '', sub('arn:aws:apigateway:${AWS::Region}:lambda:path/functions/x/invocations')],
    IdentitySource: ['method.request.header.Authorization', 'method.request.header.A, method.request.querystring.b', 'method.request.header.A,method.request.querystring.b',
      'header.Auth', 'method.request.querystring.q', 'context.requestId', 'stageVariables.v', 'method.request.body.x', ''],
    IdentityValidationExpression: ['^x$', '(', ''],
    AuthorizerResultTtlInSeconds: [-1, 0, 300, 3600, 3601],
    AuthorizerCredentials: [ROLE_ARN, 'bad', ''],
    ProviderARNs: [[], [sub('arn:aws:cognito-idp:${AWS::Region}:${AWS::AccountId}:userpool/${AWS::Region}_abc123')], ['bad']],
    AuthType: ['custom', ''],
  },
  [MODEL]: {
    Name: ['m', 'M1', 'm-4', 'm_4', 'm 4', a(128), a(129), ''],
    ContentType: ['application/json', 'text/plain', '', 'bad', a(256)],
    Schema: [{ type: 'object' }, {}, 'not json', { type: 'bad' }, { $schema: 'http://json-schema.org/draft-04/schema#', type: 'object' },
      { type: 'object', properties: { a: { $ref: 'https://apigateway.amazonaws.com/restapis/x/models/NoSuch' } } }, { type: 'string' }],
    Description: ['', a(1024)],
  },
  [VALIDATOR]: {
    Name: ['v', '', a(128), a(129), 'a b'],
    ValidateRequestBody: [true, false],
    ValidateRequestParameters: [true, false],
  },
  [GATEWAY_RESPONSE]: {
    ResponseType: ['DEFAULT_4XX', 'DEFAULT_5XX', 'UNAUTHORIZED', 'default_4xx', 'BAD', ''],
    StatusCode: ['200', '404', '599', '600', '99', '999', 'abc', ''],
    ResponseParameters: [{ 'gatewayresponse.header.x': "'y'" }, { 'gatewayresponse.header.x': 'y' }, { bad: "'y'" }, {}],
    ResponseTemplates: [{ 'application/json': '{}' }, {}],
  },
  [USAGE_PLAN]: {
    UsagePlanName: ['u', '', a(255), a(256)],
    Quota: [{ Limit: 0, Period: 'DAY' }, { Limit: -1, Period: 'DAY' }, { Limit: 100 }, { Period: 'DAY' }, { Limit: 100, Period: 'day' }, { Limit: 100, Period: 'BAD' },
      { Limit: 100, Period: 'WEEK', Offset: 6 }, { Limit: 100, Period: 'WEEK', Offset: 7 }, { Limit: 100, Period: 'DAY', Offset: 1 }, { Limit: 100, Period: 'MONTH', Offset: 27 },
      { Limit: 100, Period: 'MONTH', Offset: 28 }, { Limit: 100, Period: 'DAY', Offset: -1 }, {}],
    Throttle: [{ BurstLimit: 0, RateLimit: 0 }, { BurstLimit: -1 }, { RateLimit: -1 }, { BurstLimit: 10 }, { RateLimit: 1.5 }, {}],
    Description: ['', a(1024)],
    Tags: [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:x', Value: 'v' }]],
  },
  [API_KEY]: {
    Name: ['k', '', a(1024), a(1025)],
    Value: [a(19), a(20), a(128), a(129), '', 'a b c d e f g h i j k l', 'é'.repeat(20)],
    Enabled: [true, false],
    GenerateDistinctId: [true, false],
    CustomerId: ['c', ''],
    Description: ['', a(1024)],
  },
  [DOC_PART]: {
    Location: [{ Type: 'API' }, { Type: 'API', Method: 'GET' }, { Type: 'API', Path: '/' }, { Type: 'METHOD', Path: '/', Method: 'GET' }, { Type: 'METHOD' },
      { Type: 'RESOURCE', Path: '/' }, { Type: 'RESPONSE', Path: '/', Method: 'GET', StatusCode: '200' }, { Type: 'MODEL', Name: 'm' }, { Type: 'MODEL' },
      { Type: 'QUERY_PARAMETER', Path: '/', Method: 'GET', Name: 'q' }, { Type: 'bad' }, { Type: 'api' }, {}],
    Properties: ['{"description":"d"}', '{}', 'not json', ''],
  },
  [DOMAIN]: {
    DomainName: ['x.example.com', 'X.Example.com', '*.example.com', 'example', 'x.example.com.', 'a_b.example.com', `${a(64)}.example.com`, ''],
    EndpointConfiguration: [{ Types: ['EDGE'] }, { Types: ['REGIONAL'] }, { Types: ['PRIVATE'] }, { Types: ['EDGE', 'REGIONAL'] }, { Types: ['regional'] }, {}],
    CertificateArn: [CERT_ARN, sub(`arn:aws:acm:us-west-2:\${AWS::AccountId}:certificate/${CERT_ID}`), 'bad'],
    RegionalCertificateArn: [CERT_ARN, sub(`arn:aws:acm:us-west-2:\${AWS::AccountId}:certificate/${CERT_ID}`), 'bad'],
    SecurityPolicy: ['TLS_1_0', 'TLS_1_2', 'tls_1_2', 'bad'],
    MutualTlsAuthentication: [{ TruststoreUri: 's3://b/k.pem' }, { TruststoreUri: 'https://b/k.pem' }, {}],
  },
  [VPC_LINK]: {
    Name: ['v', '', a(255), a(256)],
    TargetArns: [[], ['bad'], [sub('arn:aws:elasticloadbalancing:${AWS::Region}:${AWS::AccountId}:loadbalancer/net/a/1111111111111111')],
      [sub('arn:aws:elasticloadbalancing:${AWS::Region}:${AWS::AccountId}:loadbalancer/app/a/1111111111111111')],
      [sub('arn:aws:elasticloadbalancing:${AWS::Region}:${AWS::AccountId}:loadbalancer/net/a/1111111111111111'), sub('arn:aws:elasticloadbalancing:${AWS::Region}:${AWS::AccountId}:loadbalancer/net/b/2222222222222222')]],
  },
};

/** 必須で、外すと参照が崩れるだけのプロパティ（外す変異を作らない）。 */
const KEEP = new Set(['RestApiId', 'ResourceId', 'ParentId', 'UsagePlanId', 'KeyId']);

function* gResource(template: any, id: string): Iterable<Mutant> {
  const r = template.Resources[id];
  const props: Props = r.Properties ?? {};
  const kind = (k: string) => `${r.Type.slice(G.length)}.${k}`;
  for (const k of Object.keys(props)) {
    if (KEEP.has(k)) continue;
    const c = clone(props); delete c[k]; yield [`omission-${kind(k)}`, withProps(template, id, c)];
  }
  for (const [k, vals] of Object.entries(VALUES[r.Type] ?? {})) {
    for (const v of vals) yield [`value-${kind(k)}`, withProps(template, id, { ...props, [k]: clone(v) })];
  }
  // 入れ子のオブジェクトの中身を 1 つずつ外す
  for (const [k, v] of Object.entries(props)) {
    if (!isObj(v) || KEEP.has(k)) continue;
    for (const f of Object.keys(v)) { const c = clone(props); delete c[k][f]; yield [`omission-${kind(`${k}.${f}`)}`, withProps(template, id, c)]; }
  }
}

/** リソースを足す変異（リソース・メソッド・デプロイ・ステージ・モデル・オーソライザー・検証・応答・使用量プラン・キー）。 */
function* gAdded(template: any): Iterable<Mutant> {
  const api = idsOf(template, REST_API)[0];
  if (!api || template.Resources[api].Properties?.Body !== undefined) return;
  const add = (kind: string, extra: Record<string, any>): Mutant => {
    const t = clone(template);
    Object.assign(t.Resources, clone(extra));
    return [kind, t];
  };
  const ref = { Ref: api };
  const root = { 'Fn::GetAtt': [api, 'RootResourceId'] };
  const method = (extra: Props = {}) => ({ Type: METHOD, Properties: { RestApiId: ref, ResourceId: root, HttpMethod: 'POST', AuthorizationType: 'NONE', Integration: { Type: 'MOCK', RequestTemplates: MOCK_TEMPLATES }, ...extra } });
  const hasMethod = idsOf(template, METHOD).length > 0;
  yield add('added-resource', { AddR: { Type: RESOURCE, Properties: { RestApiId: ref, ParentId: root, PathPart: 'z' } } });
  yield add('added-resource', { AddR: { Type: RESOURCE, Properties: { RestApiId: ref, ParentId: root, PathPart: 'z' } }, AddR2: { Type: RESOURCE, Properties: { RestApiId: ref, ParentId: root, PathPart: 'z' } } });
  yield add('added-resource', { AddR: { Type: RESOURCE, Properties: { RestApiId: ref, ParentId: root, PathPart: '{a}' } }, AddR2: { Type: RESOURCE, Properties: { RestApiId: ref, ParentId: root, PathPart: '{b}' } } });
  yield add('added-resource', { AddR: { Type: RESOURCE, Properties: { RestApiId: ref, ParentId: root, PathPart: '{proxy+}' } }, AddR2: { Type: RESOURCE, Properties: { RestApiId: ref, ParentId: { Ref: 'AddR' }, PathPart: 'z' } } });
  yield add('added-method', { AddM: method() });
  yield add('added-method', { AddM: method(), AddM2: method() });
  yield add('added-method', { AddM: method({ HttpMethod: 'ANY' }), AddM2: method({ HttpMethod: 'GET' }) });
  yield add('added-method', { AddM: method({ Integration: undefined }) });
  yield add('added-method', { AddM: method({ AuthorizationType: 'CUSTOM' }) });
  yield add('added-method', { AddM: method({ AuthorizationType: 'COGNITO_USER_POOLS', AuthorizationScopes: ['s'] }) });
  yield add('added-method', { AddM: method({ ApiKeyRequired: true }) });
  yield add('added-deployment', { AddD: { Type: DEPLOYMENT, Properties: { RestApiId: ref } } });
  yield add('added-deployment', { AddD: { Type: DEPLOYMENT, Properties: { RestApiId: ref, StageName: 'prod' } } });
  yield add('added-deployment', { AddM: method(), AddD: { Type: DEPLOYMENT, Properties: { RestApiId: ref }, DependsOn: 'AddM' } });
  yield add('added-deployment', { AddM: method(), AddD: { Type: DEPLOYMENT, Properties: { RestApiId: ref, StageName: 'prod', StageDescription: { MetricsEnabled: true, CacheTtlInSeconds: 3601 } }, DependsOn: 'AddM' } });
  yield add('added-deployment', { AddM: method(), AddD: { Type: DEPLOYMENT, Properties: { RestApiId: ref, StageName: 'prod', StageDescription: { Variables: { 'bad-key': 'v' } } }, DependsOn: 'AddM' } });
  const deps = idsOf(template, DEPLOYMENT);
  if (deps.length) {
    const d = { Ref: deps[0] };
    yield add('added-stage', { AddS: { Type: STAGE, Properties: { RestApiId: ref, DeploymentId: d, StageName: 'z' } } });
    yield add('added-stage', { AddS: { Type: STAGE, Properties: { RestApiId: ref, DeploymentId: d, StageName: 'z' } }, AddS2: { Type: STAGE, Properties: { RestApiId: ref, DeploymentId: d, StageName: 'z' } } });
    yield add('added-stage', { AddS: { Type: STAGE, Properties: { RestApiId: ref, DeploymentId: d } } });
    yield add('added-stage', { AddS: { Type: STAGE, Properties: { RestApiId: ref, StageName: 'z' } } });
  } else if (hasMethod) {
    yield add('added-stage', { AddD: { Type: DEPLOYMENT, Properties: { RestApiId: ref }, DependsOn: idsOf(template, METHOD) }, AddS: { Type: STAGE, Properties: { RestApiId: ref, DeploymentId: { Ref: 'AddD' }, StageName: 'z' } } });
  }
  yield add('added-model', { AddMo: { Type: MODEL, Properties: { RestApiId: ref, Name: 'm', ContentType: 'application/json', Schema: { type: 'object' } } } });
  yield add('added-model', { AddMo: { Type: MODEL, Properties: { RestApiId: ref, Name: 'm', ContentType: 'application/json', Schema: { type: 'object' } } },
    AddMo2: { Type: MODEL, Properties: { RestApiId: ref, Name: 'm', ContentType: 'application/json', Schema: { type: 'object' } } } });
  yield add('added-model', { AddMo: { Type: MODEL, Properties: { RestApiId: ref, ContentType: 'application/json', Schema: { type: 'object' } } } });
  yield add('added-authorizer', { AddA: { Type: AUTHORIZER, Properties: { RestApiId: ref, Name: 'a', Type: 'TOKEN', AuthorizerUri: INVOKE_ARN, IdentitySource: 'method.request.header.Authorization' } } });
  yield add('added-authorizer', { AddA: { Type: AUTHORIZER, Properties: { RestApiId: ref, Name: 'a', Type: 'TOKEN', AuthorizerUri: INVOKE_ARN } } });
  yield add('added-authorizer', { AddA: { Type: AUTHORIZER, Properties: { RestApiId: ref, Name: 'a', Type: 'REQUEST', AuthorizerUri: INVOKE_ARN, IdentitySource: 'method.request.header.A', AuthorizerResultTtlInSeconds: 300 } } });
  yield add('added-authorizer', { AddA: { Type: AUTHORIZER, Properties: { RestApiId: ref, Name: 'a', Type: 'REQUEST', AuthorizerUri: INVOKE_ARN, AuthorizerResultTtlInSeconds: 0 } } });
  yield add('added-authorizer', { AddA: { Type: AUTHORIZER, Properties: { RestApiId: ref, Name: 'a', Type: 'COGNITO_USER_POOLS', IdentitySource: 'method.request.header.Authorization' } } });
  yield add('added-authorizer', { AddA: { Type: AUTHORIZER, Properties: { RestApiId: ref, Name: 'a', Type: 'TOKEN', AuthorizerUri: INVOKE_ARN, IdentitySource: 'method.request.header.A' } },
    AddA2: { Type: AUTHORIZER, Properties: { RestApiId: ref, Name: 'a', Type: 'TOKEN', AuthorizerUri: INVOKE_ARN, IdentitySource: 'method.request.header.A' } } });
  yield add('added-validator', { AddV: { Type: VALIDATOR, Properties: { RestApiId: ref, Name: 'v', ValidateRequestBody: true } } });
  yield add('added-validator', { AddV: { Type: VALIDATOR, Properties: { RestApiId: ref, Name: 'v' } }, AddV2: { Type: VALIDATOR, Properties: { RestApiId: ref, Name: 'v' } } });
  yield add('added-gateway-response', { AddG: { Type: GATEWAY_RESPONSE, Properties: { RestApiId: ref, ResponseType: 'DEFAULT_4XX', StatusCode: '404' } } });
  yield add('added-gateway-response', { AddG: { Type: GATEWAY_RESPONSE, Properties: { RestApiId: ref, ResponseType: 'DEFAULT_4XX' } }, AddG2: { Type: GATEWAY_RESPONSE, Properties: { RestApiId: ref, ResponseType: 'DEFAULT_4XX' } } });
  yield add('added-doc-part', { AddP: { Type: DOC_PART, Properties: { RestApiId: ref, Location: { Type: 'API' }, Properties: '{"description":"d"}' } } });
  yield add('added-doc-part', { AddP: { Type: DOC_PART, Properties: { RestApiId: ref, Location: { Type: 'API' }, Properties: '{}' } }, AddP2: { Type: DOC_PART, Properties: { RestApiId: ref, Location: { Type: 'API' }, Properties: '{}' } } });
  yield add('added-usage-plan', { AddU: { Type: USAGE_PLAN, Properties: { UsagePlanName: 'u', ApiStages: [{ ApiId: ref, Stage: 'nosuch' }] } } });
  yield add('added-api-key', { AddK: { Type: API_KEY, Properties: { Name: 'k', Value: a(19) } } });
  yield add('added-api-key', { AddK: { Type: API_KEY, Properties: { Name: 'k', StageKeys: [{ RestApiId: ref, StageName: 'nosuch' }] } } });
  yield add('added-api-key', { AddK: { Type: API_KEY, Properties: { Name: 'k' } }, AddU: { Type: USAGE_PLAN, Properties: { UsagePlanName: 'u' } },
    AddUK: { Type: USAGE_PLAN_KEY, Properties: { UsagePlanId: { Ref: 'AddU' }, KeyId: { Ref: 'AddK' }, KeyType: 'API_KEY' } } });
  yield add('added-api-key', { AddK: { Type: API_KEY, Properties: { Name: 'k' } }, AddU: { Type: USAGE_PLAN, Properties: { UsagePlanName: 'u' } },
    AddUK: { Type: USAGE_PLAN_KEY, Properties: { UsagePlanId: { Ref: 'AddU' }, KeyId: { Ref: 'AddK' }, KeyType: 'BAD' } } });
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-apigw-';

export const apigatewayRestApi: ApiFamily = {
  name: 'apigateway-restapi',
  resourceTypes: TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  translationLoss: {},
  notApplicable: {
    [`${P}lambda-integration-permission`]: 'the missing invoke permission only shows when the deployed method is called (a probe custom resource sends the request); every create call succeeds',
    [`${P}lambda-integration-post`]: 'a Lambda integration with IntegrationHttpMethod other than POST is accepted by PutIntegration; the failure only shows when the method is invoked (probe)',
    [`${P}body-lambda-integration-post`]: 'the OpenAPI body with a non-POST Lambda integration imports fine; the failure only shows when the method is invoked (probe)',
    [`${P}integration-credentials-trust`]: 'the role trust is only checked when API Gateway assumes the role at invocation (probe)',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const res = pass.Resources ?? {};
    // 判定するリソースのうち、RestApi 以外を先に（ルールの対象はたいていそちら）。RestApi も 1 側面ずつ
    const ids = Object.keys(res).filter((k) => JUDGED.includes(res[k].Type))
      .sort((x, y) => Number(res[x].Type === REST_API) - Number(res[y].Type === REST_API) || x.localeCompare(y));
    for (const id of ids) yield* gResource(pass, id);
    yield* gAdded(pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const res: Resources = template.Resources ?? {};
    for (const [id, r] of Object.entries<any>(res)) {
      if (!JUDGED.includes(r.Type)) continue;
      const props = r.Properties ?? {};
      for (const k of Object.keys(props)) {
        if (KEEP.has(k)) continue;
        const n = clone(props); delete n[k]; yield [`remove ${id}.${k}`, withProps(template, id, n)];
      }
      for (const [k, v] of Object.entries(props)) {
        if (!isObj(v)) continue;
        for (const f of Object.keys(v)) { const n = clone(props); delete n[k][f]; yield [`remove ${id}.${k}.${f}`, withProps(template, id, n)]; }
      }
    }
    // ほかの論理 ID から参照されていない判定対象リソースを外す（最後の 1 つは残す）
    for (const [id, r] of Object.entries<any>(res)) {
      if (!JUDGED.includes(r.Type)) continue;
      const others = { ...res }; delete others[id];
      if (JSON.stringify(others).includes(`"${id}"`) || JSON.stringify(others).includes(`\${${id}`)) continue;
      if (Object.values(others).filter((x: any) => JUDGED.includes(x.Type)).length === 0) continue;
      const t = clone(template); delete t.Resources[id];
      yield [`remove resource ${id}`, t];
    }
  },
  focus: (template) => toApiInput(template).filter((s) => s.judged),
};
