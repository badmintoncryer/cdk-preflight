/**
 * emulator-sweep の API Gateway v2 ファミリー:
 *   AWS::ApiGatewayV2::Api                 -> CreateApi（Body があれば ImportApi。BodyS3Location は写さない）
 *   AWS::ApiGatewayV2::Route               -> CreateRoute
 *   AWS::ApiGatewayV2::Integration         -> CreateIntegration
 *   AWS::ApiGatewayV2::Stage               -> CreateStage
 *   AWS::ApiGatewayV2::Authorizer          -> CreateAuthorizer
 *   AWS::ApiGatewayV2::RouteResponse       -> CreateRouteResponse
 *   AWS::ApiGatewayV2::IntegrationResponse -> CreateIntegrationResponse
 *   AWS::ApiGatewayV2::Model               -> CreateModel（オブジェクトの Schema は JSON 文字列にする）
 *   AWS::ApiGatewayV2::Deployment          -> CreateDeployment
 *   AWS::ApiGatewayV2::DomainName          -> CreateDomainName
 *   AWS::ApiGatewayV2::ApiMapping          -> CreateApiMapping
 *   AWS::ApiGatewayV2::VpcLink             -> CreateVpcLink
 * 読み戻しは対応する Get 呼び出し、後片付けは DeleteApi（API の子リソースはまとめて消える）/ DeleteDomainName / DeleteVpcLink。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを依存順（DependsOn と Ref / GetAtt / Fn::Sub の ${X}、
 * 同順位は論理 ID 順）に 1 つずつ API に写して送り、ApiGatewayV2 のどれか 1 つが拒否されればスタックと同じく拒否とする。
 * 前提になる AWS::IAM::Role（接続ごとに 1 つを共有）/ AWS::Lambda::Function（ZipFile を index.py にして一意な名前で）/
 * AWS::Lambda::Permission（AddPermission にそのまま）/ AWS::Cognito::UserPool / AWS::Logs::LogGroup も先に作る。
 * 前提リソースの拒否は判定にしない（inconclusive）。
 *
 * CloudFormation とサービス API はほぼ同じ名前を使う。違うのは:
 *   Integration.ResponseParameters: { "<code>": { ResponseParameters: [{ Destination, Source }] } } -> { "<code>": { Destination: Source } }
 *   Model.Schema / Api.Body: JSON オブジェクト -> JSON 文字列
 * 写し方の前提:
 *   - VpcLink の SubnetIds / SecurityGroupIds に書かれた subnet-<16 進> / sg-<16 進> は、エミュレータの EC2 に接続ごとに作った
 *     サブネット / セキュリティグループ（リテラルごとに 1 つ、AZ は順に）に置き換える。エミュレータは存在しない ID を
 *     InvalidSubnetID.NotFound で断る（実測）ので、ベンチ アカウントの ID のままでは pass が通らない。形の違う値はそのまま送る。
 *   - DomainNameConfigurations[].CertificateArn の `{{resolve:ssm:/cdkpf/fixtures/acm/...}}`（ベンチの検証済み証明書）は、
 *     デプロイ先リージョンの証明書 ARN の形に置き換える。エミュレータは証明書を引かない（存在しない ARN で CreateDomainName が
 *     通る、実測）。
 *   - AWS::StackName は固定の名前 `cdkpf-emu` にする。
 * 未知のプロパティ、それ以外の組み込み関数、対象以外のリソース（ELBv2、カスタムリソース）は MapperError。黙って捨てると、
 * 送っていない入力をエミュレータが「受理した」ことになる。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-apigatewayv2 ほかは emulator-sweep 用の devDependency、client-ec2 は bundledDeps）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as apigw from '@aws-sdk/client-apigatewayv2';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateLogGroupCommand, CloudWatchLogsClient, DeleteLogGroupCommand } from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CognitoIdentityProviderClient, CreateUserPoolCommand, DeleteUserPoolCommand } from '@aws-sdk/client-cognito-identity-provider';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateSecurityGroupCommand, CreateSubnetCommand, CreateVpcCommand, EC2Client } from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { AddPermissionCommand, CreateFunctionCommand, DeleteFunctionCommand, GetFunctionCommand, LambdaClient } from '@aws-sdk/client-lambda';
// eslint-disable-next-line import/no-extraneous-dependencies
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- mapper

const V2 = 'AWS::ApiGatewayV2::';
export const API = `${V2}Api`;
const ROUTE = `${V2}Route`;
const INTEGRATION = `${V2}Integration`;
const STAGE = `${V2}Stage`;
const AUTHORIZER = `${V2}Authorizer`;
const ROUTE_RESPONSE = `${V2}RouteResponse`;
const INTEGRATION_RESPONSE = `${V2}IntegrationResponse`;
const MODEL = `${V2}Model`;
const DEPLOYMENT = `${V2}Deployment`;
const DOMAIN = `${V2}DomainName`;
const MAPPING = `${V2}ApiMapping`;
const VPC_LINK = `${V2}VpcLink`;
const ROLE = 'AWS::IAM::Role';
const FUNCTION = 'AWS::Lambda::Function';
const PERMISSION = 'AWS::Lambda::Permission';
const USER_POOL = 'AWS::Cognito::UserPool';
const LOG_GROUP = 'AWS::Logs::LogGroup';
const JUDGED = [API, ROUTE, INTEGRATION, STAGE, AUTHORIZER, ROUTE_RESPONSE, INTEGRATION_RESPONSE, MODEL, DEPLOYMENT, DOMAIN, MAPPING, VPC_LINK];
const PREREQ = [ROLE, FUNCTION, PERMISSION, USER_POOL, LOG_GROUP];
const TYPES = [...JUDGED, ...PREREQ];

/** 呼び出し時に置き換える占位（toApiInput は接続を持たないので、アカウントや作ったリソースの ID はここで止めておく）。 */
export const TOKEN = {
  account: '<<account>>',
  region: '<<region>>',
  ref: (id: string) => `<<ref:${id}>>`,
  att: (id: string, attr: string) => `<<att:${id}.${attr}>>`,
  subnet: (lit: string) => `<<subnet:${lit}>>`,
  sg: (lit: string) => `<<sg:${lit}>>`,
  cert: '<<cert>>',
};
const TOKEN_RE = /<<(account|region|cert|ref|att|subnet|sg):?([^>]*)>>/g;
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
  [API]: ['ApiId', 'ApiEndpoint'],
  [ROUTE]: ['RouteId'],
  [INTEGRATION]: ['IntegrationId'],
  [AUTHORIZER]: ['AuthorizerId'],
  [MODEL]: ['ModelId'],
  [DOMAIN]: ['RegionalDomainName', 'RegionalHostedZoneId', 'DomainNameArn'],
  [VPC_LINK]: ['VpcLinkId'],
  [FUNCTION]: ['Arn'],
  [ROLE]: ['Arn'],
  [USER_POOL]: ['Arn', 'ProviderName', 'ProviderURL', 'UserPoolId'],
  [LOG_GROUP]: ['Arn'],
};

function refToken(id: string, res: Resources, where: string): string {
  if (PSEUDO[id] !== undefined) return PSEUDO[id];
  const t = res[id]?.Type;
  if (!t) throw new MapperError(`${where}: Ref to ${id} (not a resource)`);
  if (t === ROLE || t === PERMISSION) throw new MapperError(`${where}: Ref to ${id} (${t}) is not mapped`);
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
const O = (fields: Record<string, Conv>): Conv => (v, res, w) => {
  if (!isObj(v)) throw new MapperError(`${w}: not an object`);
  only(v, Object.keys(fields), w);
  const out: Record<string, unknown> = {};
  for (const [k, c] of Object.entries(fields)) if (v[k] !== undefined) out[k] = c(v[k], res, `${w}.${k}`);
  return out;
};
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
const SUBNET: Conv = (v, res, w) => {
  const s = str(v, res, w);
  return /^subnet-([0-9a-f]{8}|[0-9a-f]{17})$/.test(s) ? TOKEN.subnet(s) : s;
};
const SG: Conv = (v, res, w) => {
  const s = str(v, res, w);
  return /^sg-([0-9a-f]{8}|[0-9a-f]{17})$/.test(s) ? TOKEN.sg(s) : s;
};
const CERT: Conv = (v, res, w) => (typeof v === 'string' && CERT_SSM.test(v) ? TOKEN.cert : str(v, res, w));

/** CloudFormation の Integration.ResponseParameters（コードごとの Destination/Source のリスト）-> API の入れ子の map。 */
export const RESPONSE_PARAMETERS: Conv = (v, res, w) => {
  if (!isObj(v)) throw new MapperError(`${w}: not a map`);
  const out: Record<string, Record<string, string>> = {};
  for (const [code, entry] of Object.entries(v)) {
    const we = `${w}.${code}`;
    if (!isObj(entry)) throw new MapperError(`${we}: not an object`);
    only(entry, ['ResponseParameters'], we);
    const list = entry.ResponseParameters ?? [];
    if (!Array.isArray(list)) throw new MapperError(`${we}.ResponseParameters: not a list`);
    const m: Record<string, string> = {};
    list.forEach((p: unknown, i: number) => {
      const wp = `${we}.ResponseParameters[${i}]`;
      if (!isObj(p)) throw new MapperError(`${wp}: not an object`);
      only(p, ['Destination', 'Source'], wp);
      const d = str(p.Destination, res, `${wp}.Destination`);
      // 同じ Destination が 2 回あると map にした時点で 1 つ消える（送っていない入力になる）
      if (d in m) throw new MapperError(`${wp}.Destination: duplicate ${d} cannot be expressed in the API map`);
      m[d] = str(p.Source, res, `${wp}.Source`);
    });
    out[code] = m;
  }
  return out;
};

const ROUTE_SETTINGS = O({ DataTraceEnabled: B, DetailedMetricsEnabled: B, LoggingLevel: S, ThrottlingBurstLimit: N, ThrottlingRateLimit: N });
const CONSTRAINTS = M(O({ Required: B }));

/** リソースタイプ -> CloudFormation のプロパティごとの写し方（名前は API と同じ）。 */
const SPEC: Record<string, Record<string, Conv>> = {
  [API]: {
    Name: S, ProtocolType: S, RouteSelectionExpression: S, Description: S, Version: S, ApiKeySelectionExpression: S,
    DisableSchemaValidation: B, DisableExecuteApiEndpoint: B, Tags: M(S), IpAddressType: S, CredentialsArn: S, RouteKey: S, Target: S,
    CorsConfiguration: O({ AllowCredentials: B, AllowHeaders: L(S), AllowMethods: L(S), AllowOrigins: L(S), ExposeHeaders: L(S), MaxAge: N }),
  },
  [ROUTE]: {
    ApiId: S, RouteKey: S, ApiKeyRequired: B, AuthorizationScopes: L(S), AuthorizationType: S, AuthorizerId: S, ModelSelectionExpression: S,
    OperationName: S, RequestModels: M(S), RequestParameters: CONSTRAINTS, RouteResponseSelectionExpression: S, Target: S,
  },
  [INTEGRATION]: {
    ApiId: S, ConnectionId: S, ConnectionType: S, ContentHandlingStrategy: S, CredentialsArn: S, Description: S, IntegrationMethod: S,
    IntegrationSubtype: S, IntegrationType: S, IntegrationUri: S, PassthroughBehavior: S, PayloadFormatVersion: S, RequestParameters: M(S),
    RequestTemplates: M(S), ResponseParameters: RESPONSE_PARAMETERS, TemplateSelectionExpression: S, TimeoutInMillis: N,
    TlsConfig: O({ ServerNameToVerify: S }),
  },
  [STAGE]: {
    ApiId: S, StageName: S, AccessLogSettings: O({ DestinationArn: S, Format: S }), AutoDeploy: B, ClientCertificateId: S,
    DefaultRouteSettings: ROUTE_SETTINGS, DeploymentId: S, Description: S, RouteSettings: M(ROUTE_SETTINGS), StageVariables: M(S), Tags: M(S),
  },
  [AUTHORIZER]: {
    ApiId: S, AuthorizerCredentialsArn: S, AuthorizerPayloadFormatVersion: S, AuthorizerResultTtlInSeconds: N, AuthorizerType: S,
    AuthorizerUri: S, EnableSimpleResponses: B, IdentitySource: L(S), IdentityValidationExpression: S,
    JwtConfiguration: O({ Audience: L(S), Issuer: S }), Name: S,
  },
  [ROUTE_RESPONSE]: { ApiId: S, RouteId: S, RouteResponseKey: S, ModelSelectionExpression: S, ResponseModels: M(S), ResponseParameters: CONSTRAINTS },
  [INTEGRATION_RESPONSE]: {
    ApiId: S, IntegrationId: S, IntegrationResponseKey: S, ContentHandlingStrategy: S, ResponseParameters: M(S), ResponseTemplates: M(S),
    TemplateSelectionExpression: S,
  },
  [MODEL]: { ApiId: S, Name: S, ContentType: S, Description: S, Schema: J },
  [DEPLOYMENT]: { ApiId: S, Description: S, StageName: S },
  [DOMAIN]: {
    DomainName: S, RoutingMode: S, Tags: M(S),
    DomainNameConfigurations: L(O({
      CertificateArn: CERT, CertificateName: S, EndpointType: S, OwnershipVerificationCertificateArn: S, SecurityPolicy: S, IpAddressType: S,
    })),
    MutualTlsAuthentication: O({ TruststoreUri: S, TruststoreVersion: S }),
  },
  [MAPPING]: { ApiId: S, DomainName: S, Stage: S, ApiMappingKey: S },
  [VPC_LINK]: { Name: S, SubnetIds: L(SUBNET), SecurityGroupIds: L(SG), Tags: M(S) },
};

export interface Step {
  readonly id: string;
  readonly type: string;
  /** 判定するリソース（ApiGatewayV2）なら true。前提リソースの拒否は inconclusive にする。 */
  readonly judged: boolean;
  /** ImportApi で送る（Api の Body）。 */
  readonly importApi?: boolean;
  readonly input: Record<string, any>;
}

function mapJudged(id: string, type: string, p: Record<string, any>, res: Resources): Step {
  const where = `${id}.Properties`;
  if (type === API && (p.Body !== undefined || p.BodyS3Location !== undefined)) {
    if (p.BodyS3Location !== undefined) throw new MapperError(`${where}.BodyS3Location: reading the definition from S3 is not mapped`);
    only(p, ['Body', 'BasePath', 'FailOnWarnings'], where);
    const input: Record<string, unknown> = { Body: J(p.Body, res, `${where}.Body`) };
    if (p.BasePath !== undefined) input.Basepath = str(p.BasePath, res, `${where}.BasePath`);
    if (p.FailOnWarnings !== undefined) input.FailOnWarnings = bool(p.FailOnWarnings, `${where}.FailOnWarnings`);
    return { id, type, judged: true, importApi: true, input };
  }
  const spec = SPEC[type];
  only(p, Object.keys(spec), where);
  const input: Record<string, unknown> = {};
  for (const [k, c] of Object.entries(spec)) if (p[k] !== undefined) input[k] = c(p[k], res, `${where}.${k}`);
  return { id, type, judged: true, input };
}

function mapPrereq(id: string, type: string, p: Record<string, any>, res: Resources): Step {
  const where = `${id}.Properties`;
  if (type === ROLE) {
    // ロールは接続ごとに 1 つを共有する（実行ロールの中身は API Gateway の呼び出しの判定に関わらない）。中身は読むだけ。
    only(p, ['AssumeRolePolicyDocument', 'ManagedPolicyArns', 'Policies', 'Path', 'Description'], where);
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
  if (type === PERMISSION) {
    only(p, ['FunctionName', 'Action', 'Principal', 'SourceArn', 'SourceAccount'], where);
    const input: Record<string, unknown> = {};
    for (const k of ['FunctionName', 'Action', 'Principal', 'SourceArn', 'SourceAccount']) if (p[k] !== undefined) input[k] = str(p[k], res, `${where}.${k}`);
    return { id, type, judged: false, input };
  }
  if (type === USER_POOL) {
    only(p, ['UserPoolName'], where);
    return { id, type, judged: false, input: p.UserPoolName === undefined ? {} : { PoolName: str(p.UserPoolName, res, `${where}.UserPoolName`) } };
  }
  only(p, ['LogGroupName', 'RetentionInDays'], where);
  return { id, type, judged: false, input: p.LogGroupName === undefined ? {} : { logGroupName: str(p.LogGroupName, res, `${where}.LogGroupName`) } };
}

/** 1 つのリソースが依存するリソース（DependsOn と、プロパティ中の Ref / GetAtt / Fn::Sub の ${X}）。 */
function depsOf(r: any, res: Resources): string[] {
  const out = new Set<string>();
  const dep = r.DependsOn;
  for (const d of Array.isArray(dep) ? dep : dep !== undefined ? [dep] : []) out.add(String(d));
  const s = JSON.stringify(r.Properties ?? {});
  for (const m of s.matchAll(/"Ref":"([^"]+)"/g)) out.add(m[1]);
  for (const m of s.matchAll(/"Fn::GetAtt":\["([^"]+)"/g)) out.add(m[1]);
  for (const m of s.matchAll(/"Fn::GetAtt":"([^".]+)\./g)) out.add(m[1]);
  for (const m of s.matchAll(/"Fn::Sub":"((?:[^"\\]|\\.)*)"/g)) for (const v of m[1].matchAll(/\$\{([^}.!]+)/g)) out.add(v[1]);
  return [...out].filter((d) => d in res);
}

/** 依存順（同順位は論理 ID 順）。循環は MapperError。 */
export function order(res: Resources): string[] {
  const ids = Object.keys(res).sort();
  const done = new Set<string>();
  const out: string[] = [];
  while (out.length < ids.length) {
    const next = ids.find((id) => !done.has(id) && depsOf(res[id], res).every((d) => done.has(d)));
    if (!next) throw new MapperError(`dependency cycle among ${ids.filter((i) => !done.has(i)).join(', ')}`);
    done.add(next);
    out.push(next);
  }
  return out;
}

/** テンプレート -> 送る順の手順。 */
export function toApiInput(template: any): Step[] {
  if (!isObj(template)) throw new MapperError('template is not an object');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources'], 'template');
  const res: Resources = isObj(template.Resources) ? template.Resources : {};
  const others = Object.keys(res).filter((k) => !TYPES.includes(res[k]?.Type));
  if (others.length) throw new MapperError(`resources not mapped: ${others.map((k) => `${k} (${res[k]?.Type})`).join(', ')}`);
  if (!Object.values(res).some((r: any) => JUDGED.includes(r.Type))) throw new MapperError('no AWS::ApiGatewayV2 resource in the template');
  return order(res).map((id): Step => {
    const r = res[id];
    only(r, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], id);
    const p = r.Properties ?? {};
    if (!isObj(p)) throw new MapperError(`${id}.Properties: not an object`);
    return JUDGED.includes(r.Type) ? mapJudged(id, r.Type, p, res) : mapPrereq(id, r.Type, p, res);
  });
}

// ---------------------------------------------------------------- emulator call

interface Clients {
  api: apigw.ApiGatewayV2Client; lambda: LambdaClient; iam: IAMClient; sts: STSClient;
  cognito: CognitoIdentityProviderClient; logs: CloudWatchLogsClient; ec2: EC2Client;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      api: new apigw.ApiGatewayV2Client(clientConfig(conn)),
      lambda: new LambdaClient(clientConfig(conn)),
      iam: new IAMClient(clientConfig(conn)),
      sts: new STSClient(clientConfig(conn)),
      cognito: new CognitoIdentityProviderClient(clientConfig(conn)),
      logs: new CloudWatchLogsClient(clientConfig(conn)),
      ec2: new EC2Client(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

const ROLE_NAME = 'cdkpf-apigwv2-exec';
interface Shared { account: string; vpc?: Promise<string>; subnets: Map<string, Promise<string>>; sgs: Map<string, Promise<string>> }
const shared = new WeakMap<EmulatorConnection, Promise<Shared>>();
function setup(conn: EmulatorConnection): Promise<Shared> {
  let a = shared.get(conn);
  if (!a) {
    a = (async () => {
      const c = clients(conn);
      const account = (await c.sts.send(new GetCallerIdentityCommand({}))).Account!;
      await c.iam.send(new CreateRoleCommand({
        RoleName: ROLE_NAME,
        AssumeRolePolicyDocument: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] }),
      })).catch((e) => { if (!/EntityAlreadyExists/.test(String(e?.name ?? ''))) throw e; });
      return { account, subnets: new Map(), sgs: new Map() };
    })().catch((e) => { shared.delete(conn); throw e; });
    shared.set(conn, a);
  }
  return a;
}

const AZS = ['a', 'b', 'c', 'd', 'e', 'f'];
function vpcOf(conn: EmulatorConnection, sh: Shared): Promise<string> {
  sh.vpc ??= clients(conn).ec2.send(new CreateVpcCommand({ CidrBlock: '10.88.0.0/16' })).then((r) => r.Vpc!.VpcId!);
  return sh.vpc;
}
/** テンプレートの subnet-<16 進> リテラル 1 つに、エミュレータのサブネット 1 つ（接続ごとに使い回す）。 */
function subnetFor(conn: EmulatorConnection, sh: Shared, lit: string): Promise<string> {
  let p = sh.subnets.get(lit);
  if (!p) {
    const n = sh.subnets.size;
    p = vpcOf(conn, sh).then(async (vpc) => (await clients(conn).ec2.send(new CreateSubnetCommand({
      VpcId: vpc, CidrBlock: `10.88.${n}.0/24`, AvailabilityZone: `${conn.region}${AZS[n % AZS.length]}`,
    }))).Subnet!.SubnetId!);
    sh.subnets.set(lit, p);
  }
  return p;
}
function sgFor(conn: EmulatorConnection, sh: Shared, lit: string): Promise<string> {
  let p = sh.sgs.get(lit);
  if (!p) {
    p = vpcOf(conn, sh).then(async (vpc) => (await clients(conn).ec2.send(new CreateSecurityGroupCommand({
      VpcId: vpc, GroupName: `cdkpf-${lit}`, Description: 'cdkpf emulator sweep',
    }))).GroupId!);
    sh.sgs.set(lit, p);
  }
  return p;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rand = () => randomBytes(6).toString('hex');
const CERT_ID = '11111111-2222-3333-4444-555555555555';

interface Made { refs: Record<string, string>; atts: Record<string, string> }

async function substitute(s: string, conn: EmulatorConnection, sh: Shared, made: Made): Promise<string> {
  const parts: Promise<string>[] = [];
  s.replace(TOKEN_RE, (m: string, kind: string, arg: string) => {
    if (kind === 'account') parts.push(Promise.resolve(sh.account));
    else if (kind === 'region') parts.push(Promise.resolve(conn.region));
    else if (kind === 'cert') parts.push(Promise.resolve(`arn:aws:acm:${conn.region}:${sh.account}:certificate/${CERT_ID}`));
    else if (kind === 'ref') parts.push(Promise.resolve(made.refs[arg] ?? m));
    else if (kind === 'att') parts.push(Promise.resolve(made.atts[arg] ?? m));
    else if (kind === 'subnet') parts.push(subnetFor(conn, sh, arg));
    else parts.push(sgFor(conn, sh, arg));
    return m;
  });
  const vals = await Promise.all(parts);
  let i = 0;
  return s.replace(TOKEN_RE, () => vals[i++]);
}

async function subst(v: unknown, conn: EmulatorConnection, sh: Shared, made: Made): Promise<any> {
  if (typeof v === 'string') return substitute(v, conn, sh, made);
  if (Array.isArray(v)) return Promise.all(v.map((x) => subst(x, conn, sh, made)));
  if (isObj(v)) {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) out[await substitute(k, conn, sh, made)] = await subst(x, conn, sh, made);
    return out;
  }
  return v;
}

const parse = (s: unknown): unknown => { try { return JSON.parse(String(s)); } catch { return s; } };

/**
 * 往復比較用の正規化。送る入力は変えない。
 *   - 送った経路の ID（ApiId / RouteId / IntegrationId、ApiMapping の DomainName）は Get の本文に必ずしも戻らないので外す
 *   - Model の Schema は JSON として比べる（空白の違いは見ない）
 */
export function roundTripView(type: string, input: Record<string, any>): Record<string, any> {
  const v = clone(input);
  delete v.ApiId;
  if (type === ROUTE_RESPONSE) delete v.RouteId;
  if (type === INTEGRATION_RESPONSE) delete v.IntegrationId;
  if (type === MAPPING) delete v.DomainName;
  if (type === MODEL && typeof v.Schema === 'string') v.Schema = parse(v.Schema);
  return v;
}
export function returnedView(type: string, got: Record<string, any>): Record<string, any> {
  const { $metadata: _m, ...v } = got;
  if (type === MODEL && typeof v.Schema === 'string') v.Schema = parse(v.Schema);
  return v;
}

/** 作成と、ID（Ref の値）・属性・読み戻し・削除の口。 */
interface Op {
  create: (c: apigw.ApiGatewayV2Client, input: any) => Promise<any>;
  ref: (out: any, input: any) => string;
  atts?: (out: any) => Record<string, string>;
  get: (c: apigw.ApiGatewayV2Client, out: any, input: any) => Promise<any>;
}
const OPS: Record<string, Op> = {
  [API]: {
    create: (c, i) => c.send(new apigw.CreateApiCommand(i)),
    ref: (o) => o.ApiId,
    atts: (o) => ({ ApiId: o.ApiId, ApiEndpoint: o.ApiEndpoint }),
    get: (c, o) => c.send(new apigw.GetApiCommand({ ApiId: o.ApiId })),
  },
  [ROUTE]: {
    create: (c, i) => c.send(new apigw.CreateRouteCommand(i)),
    ref: (o) => o.RouteId,
    atts: (o) => ({ RouteId: o.RouteId }),
    get: (c, o, i) => c.send(new apigw.GetRouteCommand({ ApiId: i.ApiId, RouteId: o.RouteId })),
  },
  [INTEGRATION]: {
    create: (c, i) => c.send(new apigw.CreateIntegrationCommand(i)),
    ref: (o) => o.IntegrationId,
    atts: (o) => ({ IntegrationId: o.IntegrationId }),
    get: (c, o, i) => c.send(new apigw.GetIntegrationCommand({ ApiId: i.ApiId, IntegrationId: o.IntegrationId })),
  },
  [STAGE]: {
    create: (c, i) => c.send(new apigw.CreateStageCommand(i)),
    ref: (o) => o.StageName,
    get: (c, o, i) => c.send(new apigw.GetStageCommand({ ApiId: i.ApiId, StageName: o.StageName })),
  },
  [AUTHORIZER]: {
    create: (c, i) => c.send(new apigw.CreateAuthorizerCommand(i)),
    ref: (o) => o.AuthorizerId,
    atts: (o) => ({ AuthorizerId: o.AuthorizerId }),
    get: (c, o, i) => c.send(new apigw.GetAuthorizerCommand({ ApiId: i.ApiId, AuthorizerId: o.AuthorizerId })),
  },
  [ROUTE_RESPONSE]: {
    create: (c, i) => c.send(new apigw.CreateRouteResponseCommand(i)),
    ref: (o) => o.RouteResponseId,
    get: (c, o, i) => c.send(new apigw.GetRouteResponseCommand({ ApiId: i.ApiId, RouteId: i.RouteId, RouteResponseId: o.RouteResponseId })),
  },
  [INTEGRATION_RESPONSE]: {
    create: (c, i) => c.send(new apigw.CreateIntegrationResponseCommand(i)),
    ref: (o) => o.IntegrationResponseId,
    get: (c, o, i) => c.send(new apigw.GetIntegrationResponseCommand({ ApiId: i.ApiId, IntegrationId: i.IntegrationId, IntegrationResponseId: o.IntegrationResponseId })),
  },
  [MODEL]: {
    create: (c, i) => c.send(new apigw.CreateModelCommand(i)),
    ref: (o) => o.ModelId,
    atts: (o) => ({ ModelId: o.ModelId }),
    get: (c, o, i) => c.send(new apigw.GetModelCommand({ ApiId: i.ApiId, ModelId: o.ModelId })),
  },
  [DEPLOYMENT]: {
    create: (c, i) => c.send(new apigw.CreateDeploymentCommand(i)),
    ref: (o) => o.DeploymentId,
    get: (c, o, i) => c.send(new apigw.GetDeploymentCommand({ ApiId: i.ApiId, DeploymentId: o.DeploymentId })),
  },
  [DOMAIN]: {
    create: (c, i) => c.send(new apigw.CreateDomainNameCommand(i)),
    ref: (o) => o.DomainName,
    atts: (o) => ({
      RegionalDomainName: o.DomainNameConfigurations?.[0]?.ApiGatewayDomainName ?? '',
      RegionalHostedZoneId: o.DomainNameConfigurations?.[0]?.HostedZoneId ?? '',
      DomainNameArn: o.DomainNameArn ?? '',
    }),
    get: (c, o) => c.send(new apigw.GetDomainNameCommand({ DomainName: o.DomainName })),
  },
  [MAPPING]: {
    create: (c, i) => c.send(new apigw.CreateApiMappingCommand(i)),
    ref: (o) => o.ApiMappingId,
    get: (c, o, i) => c.send(new apigw.GetApiMappingCommand({ DomainName: i.DomainName, ApiMappingId: o.ApiMappingId })),
  },
  [VPC_LINK]: {
    create: (c, i) => c.send(new apigw.CreateVpcLinkCommand(i)),
    ref: (o) => o.VpcLinkId,
    atts: (o) => ({ VpcLinkId: o.VpcLinkId }),
    get: (c, o) => c.send(new apigw.GetVpcLinkCommand({ VpcLinkId: o.VpcLinkId })),
  },
};

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let steps: Step[];
  try {
    steps = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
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
  try {
    for (const s of steps) {
      let input: Record<string, any>;
      try {
        input = await subst(s.input, conn, sh, made);
      } catch (e) {
        return inconclusive(`${s.id} prerequisite`, e);
      }
      if (s.type === ROLE) {
        made.atts[`${s.id}.Arn`] = `arn:aws:iam::${sh.account}:role/${ROLE_NAME}`;
        continue;
      }
      if (s.type === FUNCTION) {
        const name = `cdkpf-gw-${rand()}-${s.id}`.slice(0, 64);
        try {
          const r = await c.lambda.send(new CreateFunctionCommand({
            FunctionName: name, Runtime: input.Runtime, Handler: input.Handler,
            Role: `arn:aws:iam::${sh.account}:role/${ROLE_NAME}`, Code: { ZipFile: zipOne('index.py', input.Code) },
          }));
          cleanup.push(() => c.lambda.send(new DeleteFunctionCommand({ FunctionName: name })));
          made.refs[s.id] = name;
          made.atts[`${s.id}.Arn`] = r.FunctionArn!;
          for (let i = 0; i < 20; i++) {
            if ((await c.lambda.send(new GetFunctionCommand({ FunctionName: name }))).Configuration?.State === 'Active') break;
            await sleep(250);
          }
        } catch (e) {
          return inconclusive(`${s.id} create-function`, e);
        }
        continue;
      }
      if (s.type === PERMISSION) {
        try {
          await c.lambda.send(new AddPermissionCommand({ StatementId: `cdkpf-${s.id}`, ...(input as any) }));
        } catch (e) {
          return inconclusive(`${s.id} add-permission`, e);
        }
        continue;
      }
      if (s.type === USER_POOL) {
        try {
          const r = await c.cognito.send(new CreateUserPoolCommand({ PoolName: input.PoolName ?? `${s.id}-${rand()}` }));
          const id = r.UserPool!.Id!;
          cleanup.push(() => c.cognito.send(new DeleteUserPoolCommand({ UserPoolId: id })));
          made.refs[s.id] = id;
          Object.assign(made.atts, {
            [`${s.id}.Arn`]: r.UserPool!.Arn!, [`${s.id}.UserPoolId`]: id,
            [`${s.id}.ProviderName`]: `cognito-idp.${conn.region}.amazonaws.com/${id}`,
            [`${s.id}.ProviderURL`]: `https://cognito-idp.${conn.region}.amazonaws.com/${id}`,
          });
        } catch (e) {
          return inconclusive(`${s.id} create-user-pool`, e);
        }
        continue;
      }
      if (s.type === LOG_GROUP) {
        const name = input.logGroupName ?? `${STACK_NAME}-${s.id}-${rand()}`;
        try {
          // 固定名は前の呼び出しの残りを消してから作る（名前はステージのアクセスログ先の ARN に書かれている）
          await c.logs.send(new DeleteLogGroupCommand({ logGroupName: name })).catch(() => undefined);
          await c.logs.send(new CreateLogGroupCommand({ logGroupName: name }));
          cleanup.push(() => c.logs.send(new DeleteLogGroupCommand({ logGroupName: name })));
          made.refs[s.id] = name;
          made.atts[`${s.id}.Arn`] = `arn:aws:logs:${conn.region}:${sh.account}:log-group:${name}:*`;
        } catch (e) {
          return inconclusive(`${s.id} create-log-group`, e);
        }
        continue;
      }
      // ---- 判定するリソース
      const op = OPS[s.type];
      if (s.type === DOMAIN) {
        // 固定のドメイン名は前の呼び出しの残りを消しておく（名前は CreateDomainName の判定対象なので変えない）
        await c.api.send(new apigw.DeleteDomainNameCommand({ DomainName: input.DomainName })).catch(() => undefined);
      }
      let out: any;
      try {
        out = s.importApi ? await c.api.send(new apigw.ImportApiCommand(input as any)) : await op.create(c.api, input);
      } catch (e) {
        const se = serviceError(e);
        if (!se) return inconclusive(`${s.id} create`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message, stage: `${s.id} ${s.importApi ? 'ImportApi' : s.type.slice(V2.length)}` };
      }
      if (s.type === API) cleanup.push(() => c.api.send(new apigw.DeleteApiCommand({ ApiId: out.ApiId })));
      if (s.type === DOMAIN) cleanup.push(() => c.api.send(new apigw.DeleteDomainNameCommand({ DomainName: out.DomainName })));
      if (s.type === VPC_LINK) cleanup.push(() => c.api.send(new apigw.DeleteVpcLinkCommand({ VpcLinkId: out.VpcLinkId })));
      made.refs[s.id] = op.ref(out, input);
      for (const [k, v] of Object.entries(op.atts?.(out) ?? {})) made.atts[`${s.id}.${k}`] = v;
      if (s.importApi) continue; // 定義から作られた API の形は入力と比べられない
      let got: any;
      try {
        got = await op.get(c.api, out, input);
      } catch (e) {
        return inconclusive(`${s.id} get`, e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(s.type, input)), canonicalJson(returnedView(s.type, got)), `${s.id}.`));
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
const a = (n: number) => 'a'.repeat(n);
const httpErr = (n: number) => Array.from({ length: n }, (_, i) => `https://o${i}.example.com`);

/** リソースタイプ -> プロパティ -> 置き換える値（値域の代表、境界の両側、形の崩れ）。 */
export const VALUES: Record<string, Record<string, unknown[]>> = {
  [API]: {
    Name: ['a', '', ' ', a(128), a(129), 'テスト', 'a/b', 'a b'],
    ProtocolType: ['HTTP', 'WEBSOCKET', 'http', 'REST', ''],
    RouteSelectionExpression: ['$request.method $request.path', '$request.body.action', '${request.body.action}', '$request.body', '$request.header.x', '$request.method', '', 'action'],
    CorsConfiguration: [
      {}, { AllowOrigins: ['*'] }, { AllowOrigins: ['*'], AllowCredentials: true }, { AllowOrigins: ['https://example.com'], AllowCredentials: true },
      { AllowOrigins: ['https://*.example.com'] }, { AllowOrigins: ['example.com'] }, { AllowOrigins: [] }, { AllowOrigins: ['*', 'https://example.com'] },
      { AllowOrigins: httpErr(100) }, { AllowOrigins: ['https://example.com/'] }, { AllowOrigins: ['http://localhost:3000'] },
      { AllowMethods: ['GET', 'POST'] }, { AllowMethods: ['*'] }, { AllowMethods: ['get'] }, { AllowMethods: ['BAD'] },
      { AllowHeaders: ['*'] }, { AllowHeaders: ['*'], AllowCredentials: true, AllowOrigins: ['https://example.com'] },
      { ExposeHeaders: ['*'], AllowCredentials: true, AllowOrigins: ['https://example.com'] }, { AllowMethods: ['*'], AllowCredentials: true, AllowOrigins: ['https://example.com'] },
      { MaxAge: 0 }, { MaxAge: 86400 }, { MaxAge: 86401 }, { MaxAge: -1 }, { AllowCredentials: true },
    ],
    Description: ['', 'd', a(1024), a(1025)],
    Version: ['1', '', a(64), a(65)],
    ApiKeySelectionExpression: ['$request.header.x-api-key', '$context.authorizer.usageIdentifierKey', '$request.header.foo', 'bad'],
    DisableExecuteApiEndpoint: [true, false],
    DisableSchemaValidation: [true],
    IpAddressType: ['ipv4', 'dualstack', 'ipv6', 'IPV4'],
    Tags: [{ k: 'v' }, { 'aws:x': 'v' }, { '': 'v' }, { k: a(256) }, { k: a(257) }, { [a(128)]: 'v' }, { [a(129)]: 'v' }],
    Target: ['https://example.com', FN_ARN, 'bad'],
    RouteKey: ['GET /a', '$default', 'BAD /a'],
  },
  [ROUTE]: {
    RouteKey: ['GET /a', '$default', 'ANY /a', 'ANY /{proxy+}', 'GET /{a}', 'GET /a/{b+}/c', 'GET /{a}/{a}', 'get /a', 'GET a', 'GET /', '/a', 'GET  /a',
      '$connect', '$disconnect', 'other', 'GET /a?b', 'GET /a b', 'BADVERB /a', 'GET /a/', 'GET /a//b', 'GET /' + a(300), ''],
    AuthorizationType: ['NONE', 'JWT', 'CUSTOM', 'AWS_IAM', 'COGNITO_USER_POOLS', 'none', ''],
    AuthorizationScopes: [[], ['a'], ['a', 'a'], [a(300)]],
    ApiKeyRequired: [true, false],
    Target: ['integrations/abc', 'integrations/', 'abc', 'integration/abc', 'integrations/abc/def', ''],
    OperationName: ['op', ''],
    RouteResponseSelectionExpression: ['$default', 'bad', ''],
    ModelSelectionExpression: ['$request.body.type', 'bad'],
    RequestModels: [{ 'application/json': 'm' }, {}],
    RequestParameters: [{ 'route.request.header.x': { Required: true } }, { 'route.request.querystring.x': { Required: false } }, { bad: { Required: true } }],
    AuthorizerId: ['abc', ''],
  },
  [INTEGRATION]: {
    IntegrationType: ['AWS', 'AWS_PROXY', 'HTTP', 'HTTP_PROXY', 'MOCK', 'http_proxy'],
    IntegrationMethod: ['GET', 'POST', 'ANY', 'get', 'BAD', ''],
    IntegrationUri: ['https://example.com', 'http://example.com', 'example.com', '', 'https://example.com/{proxy}', FN_ARN, INVOKE_ARN,
      sub('arn:aws:elasticloadbalancing:${AWS::Region}:${AWS::AccountId}:listener/net/a/1111111111111111/2222222222222222'),
      sub('arn:aws:servicediscovery:${AWS::Region}:${AWS::AccountId}:service/srv-1111111111111111')],
    PayloadFormatVersion: ['1.0', '2.0', '3.0', '1', ''],
    TimeoutInMillis: [0, 49, 50, 29000, 29001, 30000, 30001],
    ConnectionType: ['INTERNET', 'VPC_LINK', 'internet'],
    ConnectionId: ['abcdef', ''],
    CredentialsArn: [ROLE_ARN, 'arn:aws:iam::*:user/*', 'bad', ''],
    IntegrationSubtype: ['SQS-SendMessage', 'SQS-ReceiveMessage', 'EventBridge-PutEvents', 'StepFunctions-StartExecution', 'StepFunctions-StartSyncExecution',
      'AppConfig-GetConfiguration', 'Kinesis-PutRecord', 'Lambda-Invoke', 'sqs-sendmessage', ''],
    PassthroughBehavior: ['WHEN_NO_MATCH', 'NEVER', 'WHEN_NO_TEMPLATES', 'bad'],
    ContentHandlingStrategy: ['CONVERT_TO_TEXT', 'CONVERT_TO_BINARY', 'bad'],
    RequestParameters: [{}, { 'append:header.x': 'y' }, { 'overwrite:path': '/a' }, { 'remove:header.x': "''" }, { 'append:querystring.x': '$request.header.y' },
      { 'badaction:header.x': 'y' }, { 'append:header.host': 'y' }, { 'overwrite:header.x-amzn-x': 'y' }, { 'append:header.x': '' },
      { 'integration.request.header.x': 'route.request.header.y' }, { 'append:body.x': 'y' }, { 'overwrite:statuscode': '200' }],
    RequestTemplates: [{ 'application/json': '{}' }, { '$default': '{}' }],
    TemplateSelectionExpression: ['\\$default', '$request.body.x', 'bad'],
    ResponseParameters: [
      { 200: { ResponseParameters: [{ Destination: 'append:header.x', Source: 'y' }] } },
      { 500: { ResponseParameters: [{ Destination: 'overwrite:statuscode', Source: '200' }] } },
      { 200: { ResponseParameters: [{ Destination: 'remove:header.x', Source: "''" }] } },
      { 200: { ResponseParameters: [{ Destination: 'append:querystring.x', Source: 'y' }] } },
      { 200: { ResponseParameters: [{ Destination: 'overwrite:path', Source: '/a' }] } },
      { 200: { ResponseParameters: [] } }, { 99: { ResponseParameters: [{ Destination: 'append:header.x', Source: 'y' }] } },
      { abc: { ResponseParameters: [{ Destination: 'append:header.x', Source: 'y' }] } },
      { '2XX': { ResponseParameters: [{ Destination: 'append:header.x', Source: 'y' }] } },
    ],
    TlsConfig: [{ ServerNameToVerify: 'example.com' }, { ServerNameToVerify: '' }, {}],
    Description: ['', a(1024), a(1025)],
  },
  [STAGE]: {
    StageName: ['$default', 'prod', 'bad stage', 'a-b', 'a_b', 'a.b', a(128), a(129), '', '$Default', '$latest'],
    AutoDeploy: [true, false],
    AccessLogSettings: [
      { DestinationArn: sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x'), Format: '$context.requestId' },
      { DestinationArn: sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x'), Format: '$context.extendedRequestId' },
      { DestinationArn: sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x'), Format: '$context.stage' },
      { DestinationArn: sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x'), Format: '{"id":"$context.requestId"}' },
      { DestinationArn: sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x'), Format: '' },
      { DestinationArn: sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x'), Format: '$context.requestId\n$context.stage' },
      { DestinationArn: sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x'), Format: `$context.requestId ${a(10000)}` },
      { DestinationArn: sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x:*'), Format: '$context.requestId' },
      { DestinationArn: sub('arn:aws:logs:eu-west-1:${AWS::AccountId}:log-group:x'), Format: '$context.requestId' },
      { DestinationArn: sub('arn:aws:firehose:${AWS::Region}:${AWS::AccountId}:deliverystream/amazon-apigateway-x'), Format: '$context.requestId' },
      { DestinationArn: sub('arn:aws:s3:::x'), Format: '$context.requestId' },
      { DestinationArn: 'bad', Format: '$context.requestId' },
      { DestinationArn: sub('arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:x') },
      { Format: '$context.requestId' },
      {},
    ],
    DefaultRouteSettings: [{ ThrottlingBurstLimit: -1 }, { ThrottlingBurstLimit: 0 }, { ThrottlingRateLimit: -1 }, { ThrottlingRateLimit: 0.5 },
      { LoggingLevel: 'INFO' }, { LoggingLevel: 'ERROR' }, { LoggingLevel: 'OFF' }, { LoggingLevel: 'BAD' }, { DataTraceEnabled: true }, { DetailedMetricsEnabled: true }, {}],
    RouteSettings: [{ 'GET /a': { ThrottlingBurstLimit: 1 } }, { 'GET /nosuch': { ThrottlingBurstLimit: 1 } }, { $default: { ThrottlingBurstLimit: 1 } }, {}],
    StageVariables: [{ a: 'b' }, { 'a-b': 'c' }, { a: 'b c' }, { a: '' }, { a: a(2048) }, { a: a(2049) }, { [a(64)]: 'b' }, { [a(65)]: 'b' }],
    Description: ['', a(1024), a(1025)],
    DeploymentId: ['abc'],
    ClientCertificateId: ['abc'],
    Tags: [{ k: 'v' }, { 'aws:x': 'v' }],
  },
  [AUTHORIZER]: {
    AuthorizerType: ['REQUEST', 'JWT', 'request', 'TOKEN', ''],
    IdentitySource: [[], ['$request.header.Authorization'], ['header.Authorization'], ['$request.querystring.a'], ['$context.requestId'], ['$stageVariables.a'],
      ['route.request.header.Auth'], ['route.request.querystring.a'], ['$request.header.A', '$request.header.B'], ['$request.header.A,$request.header.B'],
      ['route.request.header.A,route.request.querystring.B'], ['route.request.header.A', 'route.request.header.B'], ['stageVariables.a'], ['context.a'], ['']],
    AuthorizerPayloadFormatVersion: ['1.0', '2.0', '3.0', '2', ''],
    AuthorizerResultTtlInSeconds: [-1, 0, 1, 3600, 3601],
    EnableSimpleResponses: [true, false],
    AuthorizerUri: [INVOKE_ARN, FN_ARN, 'https://example.com', 'bad', ''],
    AuthorizerCredentialsArn: [ROLE_ARN, 'bad'],
    Name: ['a', '', a(128), a(129), 'a b', 'テスト'],
    IdentityValidationExpression: ['^x$', '('],
    JwtConfiguration: [{ Issuer: 'https://example.com', Audience: ['aud'] }, { Issuer: 'http://example.com', Audience: ['aud'] },
      { Issuer: 'example.com', Audience: ['aud'] }, { Issuer: 'https://example.com', Audience: [] }, { Issuer: 'https://example.com' }, { Audience: ['aud'] }, {},
      { Issuer: 'https://example.com/a?b=c', Audience: ['aud'] }, { Issuer: 'https://example.com', Audience: httpErr(50) }, { Issuer: 'https://example.com', Audience: httpErr(51) },
      { Issuer: 'https://example.com', Audience: ['aud', 'aud'] }, { Issuer: 'https://example.com', Audience: [''] }],
  },
  [ROUTE_RESPONSE]: {
    RouteResponseKey: ['$default', 'notdefault', '', '$Default'],
    ModelSelectionExpression: ['$request.body.type', 'bad'],
    ResponseModels: [{ 'application/json': 'm' }, {}],
    ResponseParameters: [{ 'route.response.header.x': { Required: true } }, { bad: { Required: true } }],
  },
  [INTEGRATION_RESPONSE]: {
    IntegrationResponseKey: ['$default', '/200/', '/2\\d\\d/', '/(/', 'bad', ''],
    ContentHandlingStrategy: ['CONVERT_TO_TEXT', 'CONVERT_TO_BINARY', 'bad'],
    TemplateSelectionExpression: ['\\$default', '$request.body.x', 'bad'],
    ResponseTemplates: [{ 'application/json': '{}' }, {}],
    ResponseParameters: [{ 'method.response.header.x': "'y'" }, { bad: 'y' }],
  },
  [MODEL]: {
    Name: ['pm3', 'p-m3', 'p_m', 'p m', a(128), a(129), ''],
    ContentType: ['application/json', 'text/plain', '', a(256), a(257)],
    Schema: [{ type: 'object' }, {}, 'not json', { type: 'bad' }, { $schema: 'http://json-schema.org/draft-04/schema#', type: 'object' }, '{"type":"object"}',
      { type: 'object', properties: { a: { $ref: 'https://example.com/x' } } }],
    Description: ['', a(1024), a(1025)],
  },
  [DEPLOYMENT]: {
    StageName: ['prod', '$default', 'nosuch', 'bad stage'],
    Description: ['', a(1024), a(1025)],
  },
  [DOMAIN]: {
    DomainName: ['x.example.com', 'BAD_Name.example.com', 'X.Example.com', '*.example.com', 'example', 'x.example.com.', a(64) + '.example.com', `${a(60)}.${a(60)}.${a(60)}.${a(60)}.com`, ''],
    DomainNameConfigurations: [
      [{ CertificateArn: sub(`arn:aws:acm:\${AWS::Region}:\${AWS::AccountId}:certificate/${CERT_ID}`), EndpointType: 'REGIONAL' }],
      [{ CertificateArn: sub(`arn:aws:acm:\${AWS::Region}:\${AWS::AccountId}:certificate/${CERT_ID}`), EndpointType: 'EDGE' }],
      [{ CertificateArn: sub(`arn:aws:acm:\${AWS::Region}:\${AWS::AccountId}:certificate/${CERT_ID}`), EndpointType: 'regional' }],
      [{ CertificateArn: sub(`arn:aws:acm:\${AWS::Region}:\${AWS::AccountId}:certificate/${CERT_ID}`) }],
      [{ CertificateArn: sub(`arn:aws:acm:us-west-2:\${AWS::AccountId}:certificate/${CERT_ID}`), EndpointType: 'REGIONAL' }],
      [{ CertificateArn: 'bad', EndpointType: 'REGIONAL' }],
      [{ EndpointType: 'REGIONAL' }],
      [{ CertificateArn: sub(`arn:aws:acm:\${AWS::Region}:\${AWS::AccountId}:certificate/${CERT_ID}`), EndpointType: 'REGIONAL', SecurityPolicy: 'TLS_1_2' }],
      [{ CertificateArn: sub(`arn:aws:acm:\${AWS::Region}:\${AWS::AccountId}:certificate/${CERT_ID}`), EndpointType: 'REGIONAL', SecurityPolicy: 'TLS_1_0' }],
      [{ CertificateArn: sub(`arn:aws:acm:\${AWS::Region}:\${AWS::AccountId}:certificate/${CERT_ID}`), EndpointType: 'REGIONAL', SecurityPolicy: 'bad' }],
      [{ CertificateArn: sub(`arn:aws:acm:\${AWS::Region}:\${AWS::AccountId}:certificate/${CERT_ID}`), EndpointType: 'REGIONAL' },
        { CertificateArn: sub(`arn:aws:acm:\${AWS::Region}:\${AWS::AccountId}:certificate/${CERT_ID}`), EndpointType: 'REGIONAL' }],
      [],
    ],
    MutualTlsAuthentication: [{ TruststoreUri: 's3://b/k.pem' }, { TruststoreUri: 'https://b/k.pem' }, {}],
  },
  [VPC_LINK]: {
    Name: ['v', '', a(128), a(129)],
    SubnetIds: [[], ['subnet-0123456789abcdef0'], ['subnet-0123456789abcdef0', 'subnet-0123456789abcdef0'], ['subnet-0123456789abcdef0', 'subnet-0123456789abcdef1'],
      ['subnet-bad'], Array.from({ length: 11 }, (_, i) => `subnet-0123456789abcde${(i + 0xa0).toString(16)}`)],
    SecurityGroupIds: [[], ['sg-0123456789abcdef0'], ['sg-bad']],
  },
  [MAPPING]: {
    ApiMappingKey: ['', 'v1', 'v1/a', '/v1', 'a b'],
    Stage: ['prod', '$default', 'nosuch'],
  },
};

/** 必須で、外すと参照が崩れるだけのプロパティ（外す変異を作らない）。 */
const KEEP = new Set(['ApiId', 'RouteId', 'IntegrationId']);

function* gResource(template: any, id: string): Iterable<Mutant> {
  const r = template.Resources[id];
  const props: Props = r.Properties ?? {};
  const kind = (k: string) => `${r.Type.slice(V2.length)}.${k}`;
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

/** API の種類の入れ替え（HTTP <-> WEBSOCKET）。WEBSOCKET には RouteSelectionExpression を足す・足さない両方。 */
function* gProtocol(template: any): Iterable<Mutant> {
  for (const id of idsOf(template, API)) {
    const p: Props = template.Resources[id].Properties ?? {};
    if (p.ProtocolType === 'HTTP') {
      yield ['protocol-swap', withProps(template, id, { ...p, ProtocolType: 'WEBSOCKET', RouteSelectionExpression: '$request.body.action' })];
      yield ['protocol-swap', withProps(template, id, { ...p, ProtocolType: 'WEBSOCKET' })];
    } else if (p.ProtocolType === 'WEBSOCKET') {
      const c: Props = { ...p, ProtocolType: 'HTTP' }; delete c.RouteSelectionExpression;
      yield ['protocol-swap', withProps(template, id, c)];
      yield ['protocol-swap', withProps(template, id, { ...p, ProtocolType: 'HTTP' })];
    }
  }
}

/** リソースを足す変異（ルート・ステージ・デプロイ・モデル・応答）。 */
function* gAdded(template: any): Iterable<Mutant> {
  const api = idsOf(template, API)[0];
  if (!api) return;
  const add = (kind: string, extra: Record<string, any>): Mutant => {
    const t = clone(template);
    Object.assign(t.Resources, clone(extra));
    return [kind, t];
  };
  const ws = template.Resources[api].Properties?.ProtocolType === 'WEBSOCKET';
  const ref = { Ref: api };
  const integ = idsOf(template, INTEGRATION)[0];
  const authz = idsOf(template, AUTHORIZER)[0];
  const key = ws ? '$connect' : 'GET /z';
  yield add('added-route', { AddR: { Type: ROUTE, Properties: { ApiId: ref, RouteKey: key } } });
  yield add('added-route', { AddR: { Type: ROUTE, Properties: { ApiId: ref, RouteKey: key } }, AddR2: { Type: ROUTE, Properties: { ApiId: ref, RouteKey: key } } });
  if (integ) {
    yield add('added-route', { AddR: { Type: ROUTE, Properties: { ApiId: ref, RouteKey: key, Target: sub(`integrations/\${${integ}}`) } } });
    yield add('added-integration-response', { AddIR: { Type: INTEGRATION_RESPONSE, Properties: { ApiId: ref, IntegrationId: { Ref: integ }, IntegrationResponseKey: '$default' } } });
  }
  if (authz) {
    for (const t of ['CUSTOM', 'JWT', 'AWS_IAM']) {
      yield add('added-route-authorizer', { AddR: { Type: ROUTE, Properties: { ApiId: ref, RouteKey: key, AuthorizationType: t, AuthorizerId: { Ref: authz } } } });
    }
    yield add('added-route-authorizer', { AddR: { Type: ROUTE, Properties: { ApiId: ref, RouteKey: key, AuthorizationType: 'JWT', AuthorizerId: { Ref: authz }, AuthorizationScopes: ['s'] } } });
  }
  for (const [name, auto] of [['$default', true], ['prod', false], ['prod', true]] as const) {
    yield add('added-stage', { AddS: { Type: STAGE, Properties: { ApiId: ref, StageName: name, AutoDeploy: auto } } });
  }
  yield add('added-stage', { AddS: { Type: STAGE, Properties: { ApiId: ref, StageName: 'prod' } }, AddS2: { Type: STAGE, Properties: { ApiId: ref, StageName: 'prod' } } });
  yield add('added-deployment', { AddD: { Type: DEPLOYMENT, Properties: { ApiId: ref } } });
  yield add('added-deployment', { AddD: { Type: DEPLOYMENT, Properties: { ApiId: ref, StageName: 'prod' } } });
  yield add('added-deployment', { AddR: { Type: ROUTE, Properties: { ApiId: ref, RouteKey: key } }, AddD: { Type: DEPLOYMENT, Properties: { ApiId: ref }, DependsOn: 'AddR' } });
  yield add('added-model', { AddM: { Type: MODEL, Properties: { ApiId: ref, Name: 'm', ContentType: 'application/json', Schema: { type: 'object' } } } });
  yield add('added-model', { AddM: { Type: MODEL, Properties: { ApiId: ref, Name: 'm', ContentType: 'application/json', Schema: { type: 'object' } } },
    AddM2: { Type: MODEL, Properties: { ApiId: ref, Name: 'm', ContentType: 'application/json', Schema: { type: 'object' } } } });
  yield add('added-authorizer', { AddA: { Type: AUTHORIZER, Properties: { ApiId: ref, Name: 'a', AuthorizerType: 'REQUEST', AuthorizerUri: INVOKE_ARN,
    IdentitySource: [ws ? 'route.request.header.Auth' : '$request.header.Authorization'], ...(ws ? {} : { AuthorizerPayloadFormatVersion: '2.0' }) } } });
  yield add('added-authorizer', { AddA: { Type: AUTHORIZER, Properties: { ApiId: ref, Name: 'a', AuthorizerType: 'JWT', IdentitySource: ['$request.header.Authorization'],
    JwtConfiguration: { Issuer: 'https://example.com', Audience: ['aud'] } } } });
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-apigwv2-';

export const apigatewayv2Api: ApiFamily = {
  name: 'apigatewayv2-api',
  resourceTypes: TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  translationLoss: {},
  notApplicable: {
    [`${P}lambda-integration-permission`]: 'the missing invoke permission only shows when the deployed route is called (a probe custom resource sends the request); every create call succeeds',
    [`${P}vpc-link-integration-uri`]: 'the pass template needs a real NLB listener (AWS::ElasticLoadBalancingV2::*) behind the VPC link; no ApiGatewayV2 call alone builds it',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const res = pass.Resources ?? {};
    // 判定するリソースのうち、Api 以外を先に（ルールの対象はたいていそちら）。Api も 1 側面ずつ
    const ids = Object.keys(res).filter((k) => JUDGED.includes(res[k].Type)).sort((x, y) => Number(res[x].Type === API) - Number(res[y].Type === API) || x.localeCompare(y));
    for (const id of ids) yield* gResource(pass, id);
    yield* gProtocol(pass);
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
