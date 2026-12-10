/**
 * emulator-sweep の AppSync ファミリー:
 *   AWS::AppSync::GraphQLApi            -> CreateGraphqlApi（EnvironmentVariables があれば続けて PutGraphqlApiEnvironmentVariables）
 *   AWS::AppSync::GraphQLSchema         -> StartSchemaCreation、GetSchemaCreationStatus が SUCCESS / FAILED になるまで待つ
 *   AWS::AppSync::DataSource            -> CreateDataSource
 *   AWS::AppSync::Resolver              -> CreateResolver
 *   AWS::AppSync::FunctionConfiguration -> CreateFunction
 *   AWS::AppSync::ApiKey                -> CreateApiKey
 *   AWS::AppSync::ApiCache              -> CreateApiCache
 *   AWS::AppSync::DomainName            -> CreateDomainName
 *   AWS::AppSync::SourceApiAssociation  -> AssociateSourceGraphqlApi
 *   AWS::AppSync::Api                   -> CreateApi（Event API）
 *   AWS::AppSync::ChannelNamespace      -> CreateChannelNamespace
 * 読み戻しは対応する Get 呼び出し（API キーは ListApiKeys）、後片付けは DisassociateSourceGraphqlApi / DeleteGraphqlApi /
 * DeleteApi / DeleteDomainName（API の子リソースは API と一緒に消える）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを依存順（DependsOn と Ref / GetAtt / Fn::Sub の ${X}、
 * 同順位は論理 ID 順）に 1 つずつ API に写して送り、AppSync のどれか 1 つが拒否されればスタックと同じく拒否とする。
 * スキーマの作成は非同期で、FAILED になったら `SchemaCreationFailed`（エミュレータの details を文面に）の拒否とする
 * （CloudFormation はこれを `did not stabilize.` としか言わないので、資格判定は silver 止まり）。
 * 前提の AWS::IAM::Role は接続ごとに 1 つを共有する（appsync.amazonaws.com の信頼ポリシーだけ）。前提の拒否は inconclusive。
 *
 * CloudFormation とサービス API の違い:
 *   - プロパティ名は先頭を小文字に（DynamoDBConfig だけ dynamodbConfig）。
 *   - Tags: [{ Key, Value }] -> { key: value }
 *   - DynamoDBConfig.DeltaSyncConfig の BaseTableTTL / DeltaSyncTableTTL: 文字列 -> 数値
 *   - GraphQLApi.EnvironmentVariables は CreateGraphqlApi の入力に無く、PutGraphqlApiEnvironmentVariables で送る
 *   - DomainName.CertificateArn の `{{resolve:ssm:/cdkpf/fixtures/acm/...}}`（ベンチの検証済み証明書）は us-east-1 の証明書 ARN の形に
 *     置き換える（エミュレータは証明書を引かない、実測）。
 * GraphQLSchema.DefinitionS3Location、*S3Location 系、Code と S3 の排他・Definition の欠落といったハンドラ自身の検査は API の入力に
 * 無いので MapperError（該当ルールは notApplicable）。未知のプロパティ、ほかの組み込み関数、対象外のリソースも MapperError。
 */
// scripts/ は開発時だけ走る（client-appsync ほかは emulator-sweep 用の devDependency、client-sts は bundledDeps）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as as from '@aws-sdk/client-appsync';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- mapper

const AS = 'AWS::AppSync::';
export const GQL = `${AS}GraphQLApi`;
const SCHEMA = `${AS}GraphQLSchema`;
const DS = `${AS}DataSource`;
const RESOLVER = `${AS}Resolver`;
const FUNCTION = `${AS}FunctionConfiguration`;
const KEY = `${AS}ApiKey`;
const CACHE = `${AS}ApiCache`;
const DOMAIN = `${AS}DomainName`;
const ASSOC = `${AS}SourceApiAssociation`;
export const EV_API = `${AS}Api`;
const NS = `${AS}ChannelNamespace`;
const ROLE = 'AWS::IAM::Role';
const JUDGED = [GQL, SCHEMA, DS, RESOLVER, FUNCTION, KEY, CACHE, DOMAIN, ASSOC, EV_API, NS];
const TYPES = [...JUDGED, ROLE];

/** 呼び出し時に置き換える占位（toApiInput は接続を持たないので、アカウントや作ったリソースの ID はここで止めておく）。 */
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

/** GetAtt で写せる属性（リソースタイプ -> 属性）。Ref の値は REF_ATTR の属性。 */
const ATTRS: Record<string, readonly string[]> = {
  [GQL]: ['ApiId', 'Arn', 'GraphQLUrl', 'RealtimeUrl', 'GraphQLDns', 'RealtimeDns', 'GraphQLEndpointArn'],
  [DS]: ['DataSourceArn', 'Name'],
  [RESOLVER]: ['ResolverArn', 'TypeName', 'FieldName'],
  [FUNCTION]: ['FunctionId', 'FunctionArn', 'DataSourceName', 'Name'],
  [KEY]: ['ApiKey', 'Arn', 'ApiKeyId'],
  [DOMAIN]: ['AppSyncDomainName', 'HostedZoneId', 'DomainNameArn'],
  [ASSOC]: ['AssociationId', 'AssociationArn', 'SourceApiId', 'SourceApiArn', 'MergedApiId', 'MergedApiArn'],
  [EV_API]: ['ApiId', 'ApiArn', 'Dns.Http', 'Dns.Realtime'],
  [NS]: ['ChannelNamespaceArn'],
  [ROLE]: ['Arn'],
};

function refToken(id: string, res: Resources, where: string): string {
  if (PSEUDO[id] !== undefined) return PSEUDO[id];
  const t = res[id]?.Type;
  if (!t) throw new MapperError(`${where}: Ref to ${id} (not a resource)`);
  if (t === ROLE || t === SCHEMA || t === CACHE) throw new MapperError(`${where}: Ref to ${id} (${t}) is not mapped`);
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
      const ga = v['Fn::GetAtt'];
      const [id, ...rest] = Array.isArray(ga) ? ga.map(String) : String(ga).split('.');
      return attToken(id, rest.join('.'), res, where);
    }
    if (typeof v['Fn::Sub'] === 'string') {
      return v['Fn::Sub'].replace(/\$\{([^}!]+)\}/g, (_m: string, name: string) => {
        const [id, ...attr] = name.split('.');
        return attr.length === 0 ? refToken(id, res, where) : attToken(id, attr.join('.'), res, where);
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

/** CloudFormation の名前 -> API の名前（先頭を小文字に。例外は RENAME）。 */
const RENAME: Record<string, string> = { DynamoDBConfig: 'dynamodbConfig' };
export const apiName = (k: string): string => RENAME[k] ?? k.charAt(0).toLowerCase() + k.slice(1);

/** 入れ子のオブジェクト。名前は apiName で写す。 */
const O = (fields: Record<string, Conv>): Conv => (v, res, w) => {
  if (!isObj(v)) throw new MapperError(`${w}: not an object`);
  only(v, Object.keys(fields), w);
  const out: Record<string, unknown> = {};
  for (const [k, c] of Object.entries(fields)) if (v[k] !== undefined) out[apiName(k)] = c(v[k], res, `${w}.${k}`);
  return out;
};

/** CloudFormation の Tags（[{ Key, Value }]）-> API の map。同じキーが 2 回あると map で 1 つ消えるので MapperError。 */
export const TAGS: Conv = (v, res, w) => {
  if (!Array.isArray(v)) throw new MapperError(`${w}: not a list`);
  const out: Record<string, string> = {};
  v.forEach((t: unknown, i: number) => {
    const wt = `${w}[${i}]`;
    if (!isObj(t)) throw new MapperError(`${wt}: not an object`);
    only(t, ['Key', 'Value'], wt);
    const k = str(t.Key, res, `${wt}.Key`);
    if (k in out) throw new MapperError(`${wt}.Key: duplicate ${k} cannot be expressed in the API map`);
    out[k] = str(t.Value, res, `${wt}.Value`);
  });
  return out;
};
const CERT: Conv = (v, res, w) => (typeof v === 'string' && CERT_SSM.test(v) ? TOKEN.cert : str(v, res, w));

const OIDC = O({ Issuer: S, ClientId: S, IatTTL: N, AuthTTL: N });
const LAMBDA_AUTH = O({ AuthorizerUri: S, AuthorizerResultTtlInSeconds: N, IdentityValidationExpression: S });
const RUNTIME = O({ Name: S, RuntimeVersion: S });
const SYNC = O({ ConflictHandler: S, ConflictDetection: S, LambdaConflictHandlerConfig: O({ LambdaConflictHandlerArn: S }) });
const AUTH_MODES = L(O({ AuthType: S }));
const ES = O({ AwsRegion: S, Endpoint: S });

/** リソースタイプ -> CloudFormation のプロパティごとの写し方。 */
const SPEC: Record<string, Record<string, Conv>> = {
  [GQL]: {
    Name: S, AuthenticationType: S, ApiType: S, Visibility: S, IntrospectionConfig: S, OwnerContact: S, MergedApiExecutionRoleArn: S,
    QueryDepthLimit: N, ResolverCountLimit: N, XrayEnabled: B, Tags: TAGS,
    LogConfig: O({ CloudWatchLogsRoleArn: S, FieldLogLevel: S, ExcludeVerboseContent: B }),
    UserPoolConfig: O({ UserPoolId: S, AwsRegion: S, DefaultAction: S, AppIdClientRegex: S }),
    OpenIDConnectConfig: OIDC,
    LambdaAuthorizerConfig: LAMBDA_AUTH,
    AdditionalAuthenticationProviders: L(O({
      AuthenticationType: S, OpenIDConnectConfig: OIDC, LambdaAuthorizerConfig: LAMBDA_AUTH,
      UserPoolConfig: O({ UserPoolId: S, AwsRegion: S, AppIdClientRegex: S }),
    })),
    EnhancedMetricsConfig: O({ DataSourceLevelMetricsBehavior: S, OperationLevelMetricsConfig: S, ResolverLevelMetricsBehavior: S }),
    EnvironmentVariables: M(S),
  },
  [SCHEMA]: { ApiId: S, Definition: S },
  [DS]: {
    ApiId: S, Name: S, Type: S, Description: S, ServiceRoleArn: S, MetricsConfig: S,
    DynamoDBConfig: O({
      TableName: S, AwsRegion: S, UseCallerCredentials: B, Versioned: B,
      DeltaSyncConfig: O({ BaseTableTTL: N, DeltaSyncTableName: S, DeltaSyncTableTTL: N }),
    }),
    LambdaConfig: O({ LambdaFunctionArn: S }),
    ElasticsearchConfig: ES,
    OpenSearchServiceConfig: ES,
    HttpConfig: O({ Endpoint: S, AuthorizationConfig: O({ AuthorizationType: S, AwsIamConfig: O({ SigningRegion: S, SigningServiceName: S }) }) }),
    RelationalDatabaseConfig: O({
      RelationalDatabaseSourceType: S,
      RdsHttpEndpointConfig: O({ AwsRegion: S, DbClusterIdentifier: S, DatabaseName: S, Schema: S, AwsSecretStoreArn: S }),
    }),
    EventBridgeConfig: O({ EventBusArn: S }),
  },
  [RESOLVER]: {
    ApiId: S, TypeName: S, FieldName: S, DataSourceName: S, RequestMappingTemplate: S, ResponseMappingTemplate: S, Kind: S,
    PipelineConfig: O({ Functions: L(S) }), SyncConfig: SYNC, CachingConfig: O({ Ttl: N, CachingKeys: L(S) }), MaxBatchSize: N,
    Runtime: RUNTIME, Code: S, MetricsConfig: S,
  },
  [FUNCTION]: {
    ApiId: S, Name: S, Description: S, DataSourceName: S, RequestMappingTemplate: S, ResponseMappingTemplate: S, FunctionVersion: S,
    SyncConfig: SYNC, MaxBatchSize: N, Runtime: RUNTIME, Code: S,
  },
  [KEY]: { ApiId: S, Description: S, Expires: N },
  [CACHE]: { ApiId: S, Ttl: N, ApiCachingBehavior: S, Type: S, TransitEncryptionEnabled: B, AtRestEncryptionEnabled: B, HealthMetricsConfig: S },
  [DOMAIN]: { DomainName: S, CertificateArn: CERT, Description: S, Tags: TAGS },
  [ASSOC]: { MergedApiIdentifier: S, SourceApiIdentifier: S, Description: S, SourceApiAssociationConfig: O({ MergeType: S }) },
  [EV_API]: {
    Name: S, OwnerContact: S, Tags: TAGS,
    EventConfig: O({
      AuthProviders: L(O({ AuthType: S, CognitoConfig: O({ UserPoolId: S, AwsRegion: S, AppIdClientRegex: S }), OpenIDConnectConfig: OIDC, LambdaAuthorizerConfig: LAMBDA_AUTH })),
      ConnectionAuthModes: AUTH_MODES, DefaultPublishAuthModes: AUTH_MODES, DefaultSubscribeAuthModes: AUTH_MODES,
      LogConfig: O({ LogLevel: S, CloudWatchLogsRoleArn: S }),
    }),
  },
  [NS]: {
    ApiId: S, Name: S, SubscribeAuthModes: AUTH_MODES, PublishAuthModes: AUTH_MODES, CodeHandlers: S, Tags: TAGS,
    HandlerConfigs: O(Object.fromEntries(['OnPublish', 'OnSubscribe'].map((k) => [k, O({
      Behavior: S, Integration: O({ DataSourceName: S, LambdaConfig: O({ InvokeType: S }) }),
    })]))),
  },
};

/** ハンドラが API を呼ぶ前に自分で見る組み合わせ。API の入力に無いので写せない（ルールは notApplicable）。 */
const S3_LOCATIONS: Record<string, readonly string[]> = {
  [SCHEMA]: ['DefinitionS3Location'],
  [RESOLVER]: ['CodeS3Location', 'RequestMappingTemplateS3Location', 'ResponseMappingTemplateS3Location'],
  [FUNCTION]: ['CodeS3Location', 'RequestMappingTemplateS3Location', 'ResponseMappingTemplateS3Location'],
  [NS]: ['CodeS3Location'],
};

export interface Step {
  readonly id: string;
  readonly type: string;
  /** 判定するリソース（AppSync）なら true。前提リソースの拒否は inconclusive にする。 */
  readonly judged: boolean;
  readonly input: Record<string, any>;
  /** GraphQLApi の EnvironmentVariables（PutGraphqlApiEnvironmentVariables で送る）。 */
  readonly env?: Record<string, string>;
}

function mapJudged(id: string, type: string, p: Record<string, any>, res: Resources): Step {
  const where = `${id}.Properties`;
  for (const k of S3_LOCATIONS[type] ?? []) {
    if (p[k] !== undefined) throw new MapperError(`${where}.${k}: reading from S3 is not mapped (the handler checks it before any API call)`);
  }
  if (type === SCHEMA && p.Definition === undefined) throw new MapperError(`${where}: no Definition (the handler rejects it before any API call)`);
  const spec = SPEC[type];
  only(p, Object.keys(spec), where);
  const input: Record<string, any> = {};
  let env: Record<string, string> | undefined;
  for (const [k, c] of Object.entries(spec)) {
    if (p[k] === undefined) continue;
    const v = c(p[k], res, `${where}.${k}`);
    if (type === GQL && k === 'EnvironmentVariables') env = v as Record<string, string>;
    else input[apiName(k)] = v;
  }
  return { id, type, judged: true, input, ...(env ? { env } : {}) };
}

function mapPrereq(id: string, _type: string, p: Record<string, any>): Step {
  // ロールは接続ごとに 1 つを共有する（AppSync の呼び出しの判定に信頼ポリシー以外は関わらない）。中身は読むだけ。
  only(p, ['AssumeRolePolicyDocument', 'ManagedPolicyArns', 'Policies', 'Path', 'Description'], `${id}.Properties`);
  return { id, type: ROLE, judged: false, input: {} };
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
  if (!Object.values(res).some((r: any) => JUDGED.includes(r.Type))) throw new MapperError('no AWS::AppSync resource in the template');
  return order(res).map((id): Step => {
    const r = res[id];
    only(r, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], id);
    const p = r.Properties ?? {};
    if (!isObj(p)) throw new MapperError(`${id}.Properties: not an object`);
    return JUDGED.includes(r.Type) ? mapJudged(id, r.Type, p, res) : mapPrereq(id, r.Type, p);
  });
}

// ---------------------------------------------------------------- emulator call

interface Clients { as: as.AppSyncClient; iam: IAMClient; sts: STSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { as: new as.AppSyncClient(clientConfig(conn)), iam: new IAMClient(clientConfig(conn)), sts: new STSClient(clientConfig(conn)) };
    for (const x of Object.values(c)) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

const ROLE_NAME = 'cdkpf-appsync-service';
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
        AssumeRolePolicyDocument: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'appsync.amazonaws.com' }, Action: 'sts:AssumeRole' }] }),
      })).catch((e) => { if (!/EntityAlreadyExists/.test(String(e?.name ?? ''))) throw e; });
      return { account };
    })().catch((e) => { shared.delete(conn); throw e; });
    shared.set(conn, a);
  }
  return a;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const CERT_ID = '11111111-2222-3333-4444-555555555555';

interface Made { refs: Record<string, string>; atts: Record<string, string> }

function substitute(s: string, conn: EmulatorConnection, sh: Shared, made: Made): string {
  return s.replace(TOKEN_RE, (m: string, kind: string, arg: string) => {
    if (kind === 'account') return sh.account;
    if (kind === 'region') return conn.region;
    if (kind === 'cert') return `arn:aws:acm:us-east-1:${sh.account}:certificate/${CERT_ID}`;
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

/**
 * 往復比較用の正規化。送る入力は変えない。
 *   - 送った経路の ID（apiId、関連づけの merged/source の識別子）は Get の本文に同じ形で戻らないので外す
 */
export function roundTripView(type: string, input: Record<string, any>): Record<string, any> {
  const v = clone(input);
  delete v.apiId;
  if (type === ASSOC) { delete v.mergedApiIdentifier; delete v.sourceApiIdentifier; }
  return v;
}

/** 作成と、ID（Ref の値）・属性・読み戻しの口。 */
interface Op {
  create: (c: as.AppSyncClient, input: any) => Promise<any>;
  ref: (out: any) => string;
  atts: (out: any) => Record<string, string>;
  get: (c: as.AppSyncClient, out: any, input: any) => Promise<any>;
}
const OPS: Record<string, Op> = {
  [GQL]: {
    create: (c, i) => c.send(new as.CreateGraphqlApiCommand(i)).then((o) => o.graphqlApi),
    ref: (o) => o.arn,
    atts: (o) => ({
      ApiId: o.apiId, Arn: o.arn, GraphQLUrl: o.uris?.GRAPHQL ?? '', RealtimeUrl: o.uris?.REALTIME ?? '',
      GraphQLDns: o.dns?.GRAPHQL ?? '', RealtimeDns: o.dns?.REALTIME ?? '', GraphQLEndpointArn: o.graphqlApiEndpointArn ?? o.arn,
    }),
    get: (c, o) => c.send(new as.GetGraphqlApiCommand({ apiId: o.apiId })).then((r) => r.graphqlApi),
  },
  [DS]: {
    create: (c, i) => c.send(new as.CreateDataSourceCommand(i)).then((o) => o.dataSource),
    ref: (o) => o.dataSourceArn,
    atts: (o) => ({ DataSourceArn: o.dataSourceArn, Name: o.name }),
    get: (c, o, i) => c.send(new as.GetDataSourceCommand({ apiId: i.apiId, name: o.name })).then((r) => r.dataSource),
  },
  [RESOLVER]: {
    create: (c, i) => c.send(new as.CreateResolverCommand(i)).then((o) => o.resolver),
    ref: (o) => o.resolverArn,
    atts: (o) => ({ ResolverArn: o.resolverArn, TypeName: o.typeName, FieldName: o.fieldName }),
    get: (c, o, i) => c.send(new as.GetResolverCommand({ apiId: i.apiId, typeName: o.typeName, fieldName: o.fieldName })).then((r) => r.resolver),
  },
  [FUNCTION]: {
    create: (c, i) => c.send(new as.CreateFunctionCommand(i)).then((o) => o.functionConfiguration),
    ref: (o) => o.functionArn,
    atts: (o) => ({ FunctionId: o.functionId, FunctionArn: o.functionArn, DataSourceName: o.dataSourceName, Name: o.name }),
    get: (c, o, i) => c.send(new as.GetFunctionCommand({ apiId: i.apiId, functionId: o.functionId })).then((r) => r.functionConfiguration),
  },
  [KEY]: {
    create: (c, i) => c.send(new as.CreateApiKeyCommand(i)).then((o) => o.apiKey),
    ref: (o) => o.id,
    atts: (o) => ({ ApiKey: o.id, ApiKeyId: o.id, Arn: o.id }),
    get: async (c, o, i) => {
      for (let token: string | undefined, n = 0; n < 20; n++) {
        const r = await c.send(new as.ListApiKeysCommand({ apiId: i.apiId, nextToken: token }));
        const k = r.apiKeys?.find((x) => x.id === o.id);
        if (k) return k;
        token = r.nextToken;
        if (!token) break;
      }
      throw new Error(`api key ${o.id} not listed`);
    },
  },
  [CACHE]: {
    create: (c, i) => c.send(new as.CreateApiCacheCommand(i)).then((o) => o.apiCache),
    ref: () => '',
    atts: () => ({}),
    get: (c, _o, i) => c.send(new as.GetApiCacheCommand({ apiId: i.apiId })).then((r) => r.apiCache),
  },
  [DOMAIN]: {
    create: (c, i) => c.send(new as.CreateDomainNameCommand(i)).then((o) => o.domainNameConfig),
    ref: (o) => o.domainName,
    atts: (o) => ({ AppSyncDomainName: o.appsyncDomainName ?? '', HostedZoneId: o.hostedZoneId ?? '', DomainNameArn: o.domainNameArn ?? '' }),
    get: (c, o) => c.send(new as.GetDomainNameCommand({ domainName: o.domainName })).then((r) => r.domainNameConfig),
  },
  [ASSOC]: {
    create: (c, i) => c.send(new as.AssociateSourceGraphqlApiCommand(i)).then((o) => o.sourceApiAssociation),
    ref: (o) => o.associationArn,
    atts: (o) => ({
      AssociationId: o.associationId, AssociationArn: o.associationArn, SourceApiId: o.sourceApiId, SourceApiArn: o.sourceApiArn,
      MergedApiId: o.mergedApiId, MergedApiArn: o.mergedApiArn,
    }),
    get: (c, o) => c.send(new as.GetSourceApiAssociationCommand({ mergedApiIdentifier: o.mergedApiId, associationId: o.associationId })).then((r) => r.sourceApiAssociation),
  },
  [EV_API]: {
    create: (c, i) => c.send(new as.CreateApiCommand(i)).then((o) => o.api),
    ref: (o) => o.apiArn,
    atts: (o) => ({ ApiId: o.apiId, ApiArn: o.apiArn, 'Dns.Http': o.dns?.HTTP ?? '', 'Dns.Realtime': o.dns?.REALTIME ?? '' }),
    get: (c, o) => c.send(new as.GetApiCommand({ apiId: o.apiId })).then((r) => r.api),
  },
  [NS]: {
    create: (c, i) => c.send(new as.CreateChannelNamespaceCommand(i)).then((o) => o.channelNamespace),
    ref: (o) => o.channelNamespaceArn,
    atts: (o) => ({ ChannelNamespaceArn: o.channelNamespaceArn }),
    get: (c, o, i) => c.send(new as.GetChannelNamespaceCommand({ apiId: i.apiId, name: o.name })).then((r) => r.channelNamespace),
  },
};

const SCHEMA_WAIT_MS = 30_000;

/**
 * 同じ手順の答えは接続ごとに覚えておく。ルールの pass テンプレートの多くが同じ形なので、変異体の多くは
 * ルールをまたいで同じ入力になる（mutate の重複排除はルールの中だけ。2026-12-10 の初回は 14,132 体が 2,607 通り）。
 * inconclusive は覚えない。
 */
const outcomeCache = new WeakMap<EmulatorConnection, Map<string, EmulatorOutcome>>();

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let steps: Step[];
  try {
    steps = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  let cache = outcomeCache.get(conn);
  if (!cache) { cache = new Map(); outcomeCache.set(conn, cache); }
  const key = JSON.stringify(canonicalJson(steps));
  const hit = cache.get(key);
  if (hit) return hit;
  const o = await callOnce(conn, steps);
  if (o.outcome !== 'inconclusive') cache.set(key, o);
  return o;
}

async function callOnce(conn: EmulatorConnection, steps: Step[]): Promise<EmulatorOutcome> {
  const c = clients(conn);
  const inconclusive = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const rejected = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return inconclusive(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message, stage };
  };
  let sh: Shared;
  try {
    sh = await setup(conn);
  } catch (e) {
    return inconclusive('account', e);
  }
  const made: Made = { refs: {}, atts: {} };
  /** 後片付けは 2 段: 関連づけを外す -> API とドメインを消す。 */
  const first: (() => Promise<unknown>)[] = [];
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  try {
    for (const s of steps) {
      const input: Record<string, any> = subst(s.input, conn, sh, made);
      if (s.type === ROLE) {
        made.atts[`${s.id}.Arn`] = `arn:aws:iam::${sh.account}:role/${ROLE_NAME}`;
        continue;
      }
      const stage = `${s.id} ${s.type.slice(AS.length)}`;
      if (s.type === SCHEMA) {
        try {
          await c.as.send(new as.StartSchemaCreationCommand({ apiId: input.apiId, definition: new TextEncoder().encode(input.definition) }));
        } catch (e) {
          return rejected(stage, e);
        }
        let status: as.GetSchemaCreationStatusCommandOutput | undefined;
        for (const t0 = Date.now(); Date.now() - t0 < SCHEMA_WAIT_MS;) {
          await sleep(500);
          try {
            status = await c.as.send(new as.GetSchemaCreationStatusCommand({ apiId: input.apiId }));
          } catch (e) {
            return inconclusive(`${s.id} schema-status`, e);
          }
          if (status.status !== 'PROCESSING' && status.status !== 'DELETING') break;
        }
        if (status?.status === 'FAILED') {
          return { outcome: 'rejected', stage, errorCode: 'SchemaCreationFailed', errorMessage: `Schema Creation Status is FAILED with details: ${status.details ?? ''}` };
        }
        if (status?.status !== 'SUCCESS' && status?.status !== 'ACTIVE') {
          return { outcome: 'inconclusive', stage: `${s.id} schema-status`, errorCode: String(status?.status ?? ''), errorMessage: status?.details ?? 'timed out' };
        }
        // 定義の往復は SDL の書式で揺れるので比べない（SUCCESS になったことが受理）
        continue;
      }
      const op = OPS[s.type];
      if (s.type === DOMAIN) {
        // 固定のドメイン名は前の呼び出しの残りを消しておく（名前は CreateDomainName の判定対象なので変えない）
        await c.as.send(new as.DeleteDomainNameCommand({ domainName: input.domainName })).catch(() => undefined);
      }
      let out: any;
      try {
        out = await op.create(c.as, input);
      } catch (e) {
        return rejected(stage, e);
      }
      if (s.type === GQL || s.type === EV_API) {
        cleanup.push(() => c.as.send(s.type === GQL ? new as.DeleteGraphqlApiCommand({ apiId: out.apiId }) : new as.DeleteApiCommand({ apiId: out.apiId })));
      }
      if (s.type === DOMAIN) cleanup.push(() => c.as.send(new as.DeleteDomainNameCommand({ domainName: out.domainName })));
      if (s.type === ASSOC) {
        first.push(() => c.as.send(new as.DisassociateSourceGraphqlApiCommand({ mergedApiIdentifier: out.mergedApiId, associationId: out.associationId })));
      }
      made.refs[s.id] = op.ref(out);
      for (const [k, v] of Object.entries(op.atts(out))) made.atts[`${s.id}.${k}`] = v;
      if (s.env) {
        try {
          await c.as.send(new as.PutGraphqlApiEnvironmentVariablesCommand({ apiId: out.apiId, environmentVariables: s.env }));
        } catch (e) {
          return rejected(`${s.id} PutGraphqlApiEnvironmentVariables`, e);
        }
      }
      let got: any;
      try {
        got = await op.get(c.as, out, input);
      } catch (e) {
        return inconclusive(`${s.id} get`, e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(s.type, input)), canonicalJson(got), `${s.id}.`));
      if (s.env) {
        try {
          const r = await c.as.send(new as.GetGraphqlApiEnvironmentVariablesCommand({ apiId: out.apiId }));
          mismatches.push(...subsetMismatches(canonicalJson(s.env), canonicalJson(r.environmentVariables ?? {}), `${s.id}.environmentVariables.`));
        } catch (e) {
          return inconclusive(`${s.id} get-env`, e);
        }
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of first.reverse()) await f().catch(() => undefined);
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
const FN_ARN = sub('arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:f');
const ROLE_ARN = sub('arn:aws:iam::${AWS::AccountId}:role/r');
const a = (n: number) => 'a'.repeat(n);
const A = (n: number) => 'A'.repeat(n);
const vars = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`K${String(i).padStart(2, '0')}`, 'v']));
const JS = (req: string, resp = 'return ctx.result;') => `export function request(ctx){${req}}\nexport function response(ctx){${resp}}\n`;
const RT = { Name: 'APPSYNC_JS', RuntimeVersion: '1.0.0' };
const POOL = { UserPoolId: 'us-east-1_aaaaaaaaa', AwsRegion: 'us-east-1' };

/** APPSYNC_JS のコード（受理されるはずの形と、リンタが断る形）。 */
export const CODES: string[] = [
  JS('return {};'),
  JS('return {};', ''),
  'export function request(ctx){return {};}\n',
  'export function response(ctx){return ctx.result;}\n',
  '',
  'not javascript (',
  JS('for (const x of [1]) {} return {};'),
  JS('for (let i = 0; i < 1; i += 1) {} return {};'),
  JS('let i = 0; while (i < 1) { i += 1; } return {};'),
  JS('let i = 0; do { i += 1; } while (i < 1); return {};'),
  JS('for (const x of [1]) { continue; } return {};'),
  JS('for (const x of [1]) { break; } return {};'),
  JS('let i = 0; i++; return {};'),
  JS('let i = 0; i--; return {};'),
  JS('let i = 0; i += 1; return {};'),
  JS('try { return {}; } catch (e) { return {}; }'),
  JS('throw new Error("x");'),
  JS('return { a: /a/.test("a") };'),
  JS('return { a: "a".match("a") };'),
  JS('return { a: this };'),
  JS('return { a: ctx instanceof Object };'),
  JS('return { a: typeof ctx };'),
  JS('return Promise.resolve({});'),
  'export async function request(ctx){return {};}\nexport function response(ctx){return ctx.result;}\n',
  'export function* request(ctx){yield 1;}\nexport function response(ctx){return ctx.result;}\n',
  'class A {}\nexport function request(ctx){return {};}\nexport function response(ctx){return ctx.result;}\n',
  JS('const f = () => ({}); return f();'),
  JS('function f(){ return {}; } return f();'),
  JS('const { a, ...rest } = ctx.args; return {};'),
  JS('return { ...ctx.args };'),
  JS('return { a: `x${1}` };'),
  JS('return { a: ctx.args?.a ?? 1 };'),
  JS('return { a: new Date() };'),
  JS('label: for (const x of [1]) { break label; } return {};'),
  JS('switch (1) { case 1: break; } return {};'),
  JS('var a = 1; return {};'),
  JS('const a = [1].map(function (x) { return x; }); return {};'),
  JS('return { a: Math.random() };'),
  'import { util } from "@aws-appsync/utils";\n' + JS('return { a: util.autoId() };'),
  'import { x } from "./other";\n' + JS('return {};'),
  'export function onPublish(ctx){return ctx.events;}\n',
  'export function onSubscribe(ctx){return null;}\n',
  'export function onPublish(ctx){return ctx.events;}\nexport function onSubscribe(ctx){return null;}\n',
];

/** GraphQL のスキーマ定義（受理されるはずの形と、AppSync が断る形）。 */
export const SCHEMAS: string[] = [
  'schema { query: Query }\ntype Query { hi: String }\n',
  'type Query { hi: String }\n',
  'type Query { hi: String }\ntype Mutation { m: String }\n',
  'schema { query: Query mutation: Mutation }\ntype Query { hi: String }\ntype Mutation { m: String }\n',
  'schema { query: Query mutation: Mutation subscription: Subscription }\ntype Query { hi: String }\ntype Mutation { m: String }\ntype Subscription { s: String @aws_subscribe(mutations: ["m"]) }\n',
  'schema { query: Query }\n',
  'type Mutation { m: String }\n',
  'schema { mutation: Mutation }\ntype Mutation { m: String }\n',
  'schema { query: Query mutation: Mutation }\ntype Query { hi: String }\n',
  'schema { query: Q }\ntype Q { hi: String }\n',
  'schema { query: Query }\nschema { query: Query }\ntype Query { hi: String }\n',
  'type Query { hi: String }\ntype Query { b: String }\n',
  'type Query { hi: String hi: String }\n',
  'type Query { hi: Foo }\n',
  'type Query { hi: [Foo] }\n',
  'type Query { hi: String! }\n',
  'type Query { hi(a: Foo): String }\n',
  'type Query { hi(a: Obj): String }\ntype Obj { x: String }\n',
  'type Query { hi(a: In): String }\ninput In { x: String }\n',
  'type Query { hi: In }\ninput In { x: String }\n',
  'type Query { hi: E }\nenum E { A B }\n',
  'type Query { hi: E }\nenum E { A A }\n',
  'type Query { hi: E }\nenum E { }\n',
  'type Query { hi: I }\ninterface I { x: String }\ntype T implements I { y: String }\n',
  'type Query { hi: I }\ninterface I { x: String }\ntype T implements I { x: String }\n',
  'type Query { hi: U }\nunion U = A | B\ntype A { a: String }\ntype B { b: String }\n',
  'type Query { hi: U }\nunion U = A | String\ntype A { a: String }\n',
  'type Query { hi: AWSDateTime a: AWSJSON b: AWSEmail c: AWSURL d: AWSPhone e: AWSIPAddress f: AWSTimestamp g: AWSDate h: AWSTime }\n',
  'type Query { hi: DateTime }\n',
  'scalar DateTime\ntype Query { hi: DateTime }\n',
  'type Query { hi: String @aws_api_key }\n',
  'type Query { hi: String @aws_iam @aws_cognito_user_pools }\n',
  'type Query { hi: String @nosuch }\n',
  'directive @d on FIELD_DEFINITION\ntype Query { hi: String @d }\n',
  'type Query { hi: String }\nextend type Query { b: String }\n',
  'type Query { hi: String }\nextend type Nope { b: String }\n',
  'type Query { __hi: String }\n',
  'type Query { }\n',
  'type Query { hi: String\n',
  '',
  ' ',
  '"""doc"""\ntype Query { "d" hi: String }\n',
  '# comment\ntype Query { hi: String }\n',
  'type Query { hi(a: String = 1): String }\n',
  'type Query { hi(a: Int = 1): String }\n',
  'type Query { hi: Int hi2: Float hi3: Boolean hi4: ID }\n',
];

const ENDPOINT_OS = 'https://search-x-aaaaaaaaaaaaaaaaaaaaaaaaaa.us-east-1.es.amazonaws.com';
const DELTA = { BaseTableTTL: '0', DeltaSyncTableName: 'd', DeltaSyncTableTTL: '0' };

/** リソースタイプ -> プロパティ -> 置き換える値（値域の代表、境界の両側、形の崩れ）。 */
export const VALUES: Record<string, Record<string, unknown[]>> = {
  [GQL]: {
    Name: ['a', '', ' ', 'a b', 'a-b', 'テスト', a(65), a(66)],
    AuthenticationType: ['API_KEY', 'AWS_IAM', 'AMAZON_COGNITO_USER_POOLS', 'OPENID_CONNECT', 'AWS_LAMBDA', 'api_key', 'BAD', ''],
    ApiType: ['GRAPHQL', 'MERGED', 'graphql', 'GRAPHQL_MERGED', ''],
    Visibility: ['GLOBAL', 'PRIVATE', 'global', 'PUBLIC', ''],
    IntrospectionConfig: ['ENABLED', 'DISABLED', 'enabled', 'OFF', ''],
    QueryDepthLimit: [-1, 0, 1, 75, 76],
    ResolverCountLimit: [-1, 0, 1, 10000, 10001],
    XrayEnabled: [true, false],
    OwnerContact: ['o', '', a(250), a(251)],
    MergedApiExecutionRoleArn: [ROLE_ARN, 'bad'],
    LogConfig: [
      { CloudWatchLogsRoleArn: ROLE_ARN, FieldLogLevel: 'ALL' }, { CloudWatchLogsRoleArn: ROLE_ARN, FieldLogLevel: 'ERROR' },
      { CloudWatchLogsRoleArn: ROLE_ARN, FieldLogLevel: 'NONE' }, { CloudWatchLogsRoleArn: ROLE_ARN, FieldLogLevel: 'INFO' },
      { CloudWatchLogsRoleArn: ROLE_ARN, FieldLogLevel: 'DEBUG' }, { CloudWatchLogsRoleArn: ROLE_ARN, FieldLogLevel: 'all' },
      { CloudWatchLogsRoleArn: ROLE_ARN, FieldLogLevel: 'ALL', ExcludeVerboseContent: true }, { FieldLogLevel: 'ALL' },
      { CloudWatchLogsRoleArn: ROLE_ARN }, { CloudWatchLogsRoleArn: 'bad', FieldLogLevel: 'ALL' }, {},
    ],
    UserPoolConfig: [
      { ...POOL, DefaultAction: 'ALLOW' }, { ...POOL, DefaultAction: 'DENY' }, { ...POOL, DefaultAction: 'allow' }, POOL,
      { UserPoolId: POOL.UserPoolId, DefaultAction: 'ALLOW' }, { AwsRegion: 'us-east-1', DefaultAction: 'ALLOW' },
      { ...POOL, AwsRegion: 'not-a-region', DefaultAction: 'ALLOW' }, { ...POOL, AwsRegion: 'us-west-2', DefaultAction: 'ALLOW' },
      { ...POOL, DefaultAction: 'ALLOW', AppIdClientRegex: '(' }, { ...POOL, UserPoolId: 'bad', DefaultAction: 'ALLOW' }, {},
    ],
    OpenIDConnectConfig: [
      { Issuer: 'https://example.com' }, { Issuer: 'http://example.com' }, { Issuer: 'example.com' }, { Issuer: '' }, {},
      { Issuer: 'https://example.com', ClientId: 'c' }, { Issuer: 'https://example.com', IatTTL: -1 }, { Issuer: 'https://example.com', IatTTL: 0 },
      { Issuer: 'https://example.com', AuthTTL: -1 }, { Issuer: 'https://example.com', AuthTTL: 3600000 },
    ],
    LambdaAuthorizerConfig: [
      { AuthorizerUri: FN_ARN }, { AuthorizerUri: 'bad' }, { AuthorizerUri: '' }, {},
      { AuthorizerUri: FN_ARN, AuthorizerResultTtlInSeconds: -1 }, { AuthorizerUri: FN_ARN, AuthorizerResultTtlInSeconds: 0 },
      { AuthorizerUri: FN_ARN, AuthorizerResultTtlInSeconds: 3600 }, { AuthorizerUri: FN_ARN, AuthorizerResultTtlInSeconds: 3601 },
      { AuthorizerUri: FN_ARN, IdentityValidationExpression: '^Bearer' }, { AuthorizerUri: FN_ARN, IdentityValidationExpression: '(' },
    ],
    AdditionalAuthenticationProviders: [
      [], [{ AuthenticationType: 'AWS_IAM' }], [{ AuthenticationType: 'API_KEY' }], [{ AuthenticationType: 'AWS_IAM' }, { AuthenticationType: 'AWS_IAM' }],
      [{ AuthenticationType: 'AWS_IAM' }, { AuthenticationType: 'API_KEY' }],
      [{ AuthenticationType: 'OPENID_CONNECT' }], [{ AuthenticationType: 'OPENID_CONNECT', OpenIDConnectConfig: { Issuer: 'https://example.com' } }],
      [{ AuthenticationType: 'OPENID_CONNECT', OpenIDConnectConfig: { Issuer: 'example.com' } }],
      [{ AuthenticationType: 'AMAZON_COGNITO_USER_POOLS' }], [{ AuthenticationType: 'AMAZON_COGNITO_USER_POOLS', UserPoolConfig: POOL }],
      [{ AuthenticationType: 'AWS_LAMBDA' }], [{ AuthenticationType: 'AWS_LAMBDA', LambdaAuthorizerConfig: { AuthorizerUri: FN_ARN } }],
      [{ AuthenticationType: 'AWS_LAMBDA', LambdaAuthorizerConfig: { AuthorizerUri: FN_ARN } }, { AuthenticationType: 'AWS_LAMBDA', LambdaAuthorizerConfig: { AuthorizerUri: FN_ARN } }],
      [{ AuthenticationType: 'AWS_IAM', OpenIDConnectConfig: { Issuer: 'https://example.com' } }],
      [{ AuthenticationType: 'BAD' }], [{}],
    ],
    EnvironmentVariables: [
      {}, { A: 'v' }, { a: 'v' }, { A1: 'v' }, { '1A': 'v' }, { A_B: 'v' }, { 'A-B': 'v' }, { 'A B': 'v' }, { A: '' }, { AB: '' },
      { AB: a(512) }, { AB: a(513) }, { [A(64)]: 'v' }, { [A(65)]: 'v' }, vars(50), vars(51), { aws_x: 'v' }, { AWS_X: 'v' }, { _A: 'v' },
    ],
    EnhancedMetricsConfig: [
      { DataSourceLevelMetricsBehavior: 'FULL_REQUEST_DATA_SOURCE_METRICS', OperationLevelMetricsConfig: 'ENABLED', ResolverLevelMetricsBehavior: 'FULL_REQUEST_RESOLVER_METRICS' },
      { DataSourceLevelMetricsBehavior: 'PER_DATA_SOURCE_METRICS', OperationLevelMetricsConfig: 'DISABLED', ResolverLevelMetricsBehavior: 'PER_RESOLVER_METRICS' },
      { DataSourceLevelMetricsBehavior: 'ALL', OperationLevelMetricsConfig: 'ENABLED', ResolverLevelMetricsBehavior: 'PER_RESOLVER_METRICS' },
      { DataSourceLevelMetricsBehavior: 'PER_DATA_SOURCE_METRICS', OperationLevelMetricsConfig: 'ON', ResolverLevelMetricsBehavior: 'PER_RESOLVER_METRICS' },
      { DataSourceLevelMetricsBehavior: 'PER_DATA_SOURCE_METRICS', OperationLevelMetricsConfig: 'DISABLED', ResolverLevelMetricsBehavior: 'ALL' },
      { OperationLevelMetricsConfig: 'ENABLED' }, { DataSourceLevelMetricsBehavior: 'PER_DATA_SOURCE_METRICS' }, {},
    ],
    Tags: [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:x', Value: 'v' }], [{ Key: '', Value: 'v' }], [{ Key: 'k', Value: '' }], [{ Key: a(129), Value: 'v' }], [{ Key: 'k', Value: a(257) }], []],
  },
  [SCHEMA]: { Definition: SCHEMAS },
  [DS]: {
    Name: ['ds1', 'ds_1', 'ds-1', '1ds', '', a(65), a(66), 'ds 1'],
    Type: ['NONE', 'AWS_LAMBDA', 'AMAZON_DYNAMODB', 'HTTP', 'RELATIONAL_DATABASE', 'AMAZON_ELASTICSEARCH', 'AMAZON_OPENSEARCH_SERVICE', 'AMAZON_EVENTBRIDGE',
      'AMAZON_BEDROCK_RUNTIME', 'none', 'BAD', ''],
    Description: ['', 'd', a(256), a(257)],
    ServiceRoleArn: [ROLE_ARN, 'bad', ''],
    MetricsConfig: ['ENABLED', 'DISABLED', 'ON', ''],
    DynamoDBConfig: [
      { TableName: 't', AwsRegion: 'us-east-1' }, { TableName: 't', AwsRegion: 'us-west-2' }, { TableName: 't' }, { AwsRegion: 'us-east-1' },
      { TableName: 't', AwsRegion: 'not-a-region' }, { TableName: '', AwsRegion: 'us-east-1' }, { TableName: 't', AwsRegion: 'us-east-1', UseCallerCredentials: true },
      { TableName: 't', AwsRegion: 'us-east-1', Versioned: true }, { TableName: 't', AwsRegion: 'us-east-1', Versioned: true, DeltaSyncConfig: DELTA },
      { TableName: 't', AwsRegion: 'us-east-1', DeltaSyncConfig: DELTA }, { TableName: 't', AwsRegion: 'us-east-1', Versioned: true, DeltaSyncConfig: { ...DELTA, BaseTableTTL: '-1' } },
      { TableName: 't', AwsRegion: 'us-east-1', Versioned: true, DeltaSyncConfig: { DeltaSyncTableName: 'd' } }, {},
    ],
    LambdaConfig: [{ LambdaFunctionArn: FN_ARN }, { LambdaFunctionArn: 'bad' }, { LambdaFunctionArn: sub('arn:aws:lambda:us-west-2:${AWS::AccountId}:function:f') }, {}],
    HttpConfig: [
      { Endpoint: 'https://example.com' }, { Endpoint: 'http://example.com' }, { Endpoint: 'ftp://example.com' }, { Endpoint: 'example.com' }, { Endpoint: '' }, {},
      { Endpoint: 'https://example.com/path' }, { Endpoint: 'https://example.com:8443' },
      { Endpoint: 'https://example.com', AuthorizationConfig: { AuthorizationType: 'AWS_IAM', AwsIamConfig: { SigningRegion: 'us-east-1', SigningServiceName: 'states' } } },
      { Endpoint: 'https://example.com', AuthorizationConfig: { AuthorizationType: 'AWS_IAM' } },
      { Endpoint: 'https://example.com', AuthorizationConfig: { AuthorizationType: 'AWS_LAMBDA' } },
      { Endpoint: 'https://example.com', AuthorizationConfig: { AuthorizationType: 'aws_iam' } }, { Endpoint: 'https://example.com', AuthorizationConfig: {} },
    ],
    RelationalDatabaseConfig: [
      { RelationalDatabaseSourceType: 'RDS_HTTP_ENDPOINT', RdsHttpEndpointConfig: { AwsRegion: 'us-east-1', DbClusterIdentifier: sub('arn:aws:rds:us-east-1:${AWS::AccountId}:cluster:c'), AwsSecretStoreArn: sub('arn:aws:secretsmanager:us-east-1:${AWS::AccountId}:secret:s') } },
      { RelationalDatabaseSourceType: 'RDS_MYSQL', RdsHttpEndpointConfig: { AwsRegion: 'us-east-1', DbClusterIdentifier: 'c', AwsSecretStoreArn: sub('arn:aws:secretsmanager:us-east-1:${AWS::AccountId}:secret:s') } },
      { RelationalDatabaseSourceType: 'RDS_HTTP_ENDPOINT' }, { RdsHttpEndpointConfig: { AwsRegion: 'us-east-1', DbClusterIdentifier: 'c', AwsSecretStoreArn: 'bad' } }, {},
    ],
    OpenSearchServiceConfig: [{ AwsRegion: 'us-east-1', Endpoint: ENDPOINT_OS }, { AwsRegion: 'us-east-1', Endpoint: 'bad' }, { Endpoint: ENDPOINT_OS }, { AwsRegion: 'not-a-region', Endpoint: ENDPOINT_OS }, {}],
    ElasticsearchConfig: [{ AwsRegion: 'us-east-1', Endpoint: ENDPOINT_OS }, {}],
    EventBridgeConfig: [{ EventBusArn: sub('arn:aws:events:${AWS::Region}:${AWS::AccountId}:event-bus/default') }, { EventBusArn: 'bad' }, {}],
  },
  [RESOLVER]: {
    TypeName: ['Query', 'Mutation', 'Subscription', 'Nope', 'query', ''],
    FieldName: ['hi', 'nosuchfield', ''],
    Kind: ['UNIT', 'PIPELINE', 'unit', 'BAD', ''],
    DataSourceName: ['ds1', 'nosuchds', ''],
    RequestMappingTemplate: ['{}', '{"version":"2018-05-29"}', '', '#if(', a(65537)],
    ResponseMappingTemplate: ['$util.toJson($ctx.result)', '', '#if('],
    Runtime: [RT, { Name: 'APPSYNC_JS', RuntimeVersion: '2.0.0' }, { Name: 'APPSYNC_JS', RuntimeVersion: '1.0' }, { Name: 'appsync_js', RuntimeVersion: '1.0.0' },
      { Name: 'NODEJS', RuntimeVersion: '1.0.0' }, { Name: 'APPSYNC_JS' }, { RuntimeVersion: '1.0.0' }, {}],
    Code: CODES,
    PipelineConfig: [{ Functions: [] }, { Functions: ['nosuchfn'] }, {}],
    CachingConfig: [{ Ttl: 0 }, { Ttl: 1 }, { Ttl: 3600 }, { Ttl: 3601 }, { Ttl: -1 }, { Ttl: 60, CachingKeys: ['$context.arguments.id'] },
      { Ttl: 60, CachingKeys: ['$context.identity.sub'] }, { Ttl: 60, CachingKeys: ['bad'] }, { Ttl: 60, CachingKeys: [] }, { CachingKeys: ['$context.arguments.id'] }, {}],
    MaxBatchSize: [-1, 0, 1, 2000, 2001],
    SyncConfig: [
      { ConflictDetection: 'VERSION', ConflictHandler: 'OPTIMISTIC_CONCURRENCY' }, { ConflictDetection: 'VERSION', ConflictHandler: 'AUTOMERGE' },
      { ConflictDetection: 'NONE' }, { ConflictDetection: 'NONE', ConflictHandler: 'AUTOMERGE' }, { ConflictDetection: 'VERSION', ConflictHandler: 'LAMBDA' },
      { ConflictDetection: 'VERSION', ConflictHandler: 'LAMBDA', LambdaConflictHandlerConfig: { LambdaConflictHandlerArn: FN_ARN } },
      { ConflictDetection: 'VERSION', ConflictHandler: 'NONE' }, { ConflictDetection: 'BAD' }, { ConflictHandler: 'AUTOMERGE' }, {},
    ],
    MetricsConfig: ['ENABLED', 'DISABLED', 'ON', ''],
  },
  [FUNCTION]: {
    Name: ['fn1', 'fn_1', 'fn-1', '1fn', '', a(65), a(66)],
    Description: ['', a(256), a(257)],
    DataSourceName: ['ds1', 'nosuchds', ''],
    FunctionVersion: ['2018-05-29', '2017-02-28', '2019-01-01', ''],
    RequestMappingTemplate: ['{}', '', '#if('],
    ResponseMappingTemplate: ['$util.toJson($ctx.result)', ''],
    Runtime: [RT, { Name: 'APPSYNC_JS', RuntimeVersion: '2.0.0' }, { Name: 'appsync_js', RuntimeVersion: '1.0.0' }, { Name: 'APPSYNC_JS' }, {}],
    Code: CODES,
    MaxBatchSize: [-1, 0, 1, 2000, 2001],
    SyncConfig: [{ ConflictDetection: 'VERSION', ConflictHandler: 'OPTIMISTIC_CONCURRENCY' }, { ConflictDetection: 'NONE', ConflictHandler: 'AUTOMERGE' },
      { ConflictDetection: 'VERSION', ConflictHandler: 'LAMBDA' }, { ConflictDetection: 'NONE' }, {}],
  },
  [KEY]: {
    Description: ['', 'd', a(256), a(257)],
    // 過去、2001-09-09、2100-01-01、上の境界。いまからの相対値は変異体の重複排除を壊すので使わない
    Expires: [0, 1, 999999999, 1000000000, 4102444800, 99999999999, 100000000000, 100000000001, -1, 1.5],
  },
  [CACHE]: {
    Ttl: [-1, 0, 1, 3600, 3601],
    ApiCachingBehavior: ['FULL_REQUEST_CACHING', 'PER_RESOLVER_CACHING', 'OPERATION_LEVEL_CACHING', 'full_request_caching', 'BAD', ''],
    Type: ['SMALL', 'MEDIUM', 'LARGE', 'XLARGE', 'LARGE_2X', 'LARGE_4X', 'LARGE_8X', 'LARGE_12X', 'T2_SMALL', 'T2_MEDIUM', 'R4_LARGE', 'small', 'BAD', ''],
    TransitEncryptionEnabled: [true, false],
    AtRestEncryptionEnabled: [true, false],
    HealthMetricsConfig: ['ENABLED', 'DISABLED', 'ON', ''],
  },
  [DOMAIN]: {
    DomainName: ['x.example.com', 'X.Example.com', '*.example.com', 'example', 'bad_name.example.com', 'x.example.com.', a(64) + '.example.com', ''],
    CertificateArn: [sub(`arn:aws:acm:us-east-1:\${AWS::AccountId}:certificate/${CERT_ID}`), sub(`arn:aws:acm:us-west-2:\${AWS::AccountId}:certificate/${CERT_ID}`), 'bad', ''],
    Description: ['', a(255), a(256)],
    Tags: [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:x', Value: 'v' }]],
  },
  [ASSOC]: {
    Description: ['', 'd', a(256), a(257)],
    SourceApiAssociationConfig: [{ MergeType: 'MANUAL_MERGE' }, { MergeType: 'AUTO_MERGE' }, { MergeType: 'AUTOMERGE' }, { MergeType: 'manual_merge' }, {}],
  },
  [EV_API]: {
    Name: ['ev', 'ev-api', 'ev api', '', a(50), a(51)],
    OwnerContact: ['o', '', a(250), a(251)],
    EventConfig: [
      ...['API_KEY', 'AWS_IAM'].map((t) => ({ AuthProviders: [{ AuthType: t }], ConnectionAuthModes: [{ AuthType: t }], DefaultPublishAuthModes: [{ AuthType: t }], DefaultSubscribeAuthModes: [{ AuthType: t }] })),
      ...['AMAZON_COGNITO_USER_POOLS', 'OPENID_CONNECT', 'AWS_LAMBDA'].map((t) => ({ AuthProviders: [{ AuthType: t }], ConnectionAuthModes: [{ AuthType: t }], DefaultPublishAuthModes: [{ AuthType: t }], DefaultSubscribeAuthModes: [{ AuthType: t }] })),
      { AuthProviders: [{ AuthType: 'AMAZON_COGNITO_USER_POOLS', CognitoConfig: POOL }], ConnectionAuthModes: [{ AuthType: 'AMAZON_COGNITO_USER_POOLS' }], DefaultPublishAuthModes: [{ AuthType: 'AMAZON_COGNITO_USER_POOLS' }], DefaultSubscribeAuthModes: [{ AuthType: 'AMAZON_COGNITO_USER_POOLS' }] },
      { AuthProviders: [{ AuthType: 'OPENID_CONNECT', OpenIDConnectConfig: { Issuer: 'https://example.com' } }], ConnectionAuthModes: [{ AuthType: 'OPENID_CONNECT' }], DefaultPublishAuthModes: [{ AuthType: 'OPENID_CONNECT' }], DefaultSubscribeAuthModes: [{ AuthType: 'OPENID_CONNECT' }] },
      { AuthProviders: [{ AuthType: 'AWS_LAMBDA', LambdaAuthorizerConfig: { AuthorizerUri: FN_ARN } }], ConnectionAuthModes: [{ AuthType: 'AWS_LAMBDA' }], DefaultPublishAuthModes: [{ AuthType: 'AWS_LAMBDA' }], DefaultSubscribeAuthModes: [{ AuthType: 'AWS_LAMBDA' }] },
      { AuthProviders: [{ AuthType: 'API_KEY' }, { AuthType: 'AWS_IAM' }], ConnectionAuthModes: [{ AuthType: 'API_KEY' }, { AuthType: 'AWS_IAM' }], DefaultPublishAuthModes: [{ AuthType: 'AWS_IAM' }], DefaultSubscribeAuthModes: [{ AuthType: 'API_KEY' }] },
      { AuthProviders: [{ AuthType: 'API_KEY' }, { AuthType: 'API_KEY' }], ConnectionAuthModes: [{ AuthType: 'API_KEY' }], DefaultPublishAuthModes: [{ AuthType: 'API_KEY' }], DefaultSubscribeAuthModes: [{ AuthType: 'API_KEY' }] },
      { AuthProviders: [{ AuthType: 'API_KEY' }], ConnectionAuthModes: [{ AuthType: 'AWS_IAM' }], DefaultPublishAuthModes: [{ AuthType: 'API_KEY' }], DefaultSubscribeAuthModes: [{ AuthType: 'API_KEY' }] },
      { AuthProviders: [{ AuthType: 'API_KEY' }], ConnectionAuthModes: [{ AuthType: 'API_KEY' }], DefaultPublishAuthModes: [{ AuthType: 'AWS_IAM' }], DefaultSubscribeAuthModes: [{ AuthType: 'API_KEY' }] },
      { AuthProviders: [{ AuthType: 'API_KEY' }], ConnectionAuthModes: [{ AuthType: 'API_KEY' }], DefaultPublishAuthModes: [{ AuthType: 'API_KEY' }], DefaultSubscribeAuthModes: [{ AuthType: 'AWS_IAM' }] },
      { AuthProviders: [{ AuthType: 'API_KEY' }], ConnectionAuthModes: [{ AuthType: 'API_KEY' }], DefaultPublishAuthModes: [{ AuthType: 'API_KEY' }], DefaultSubscribeAuthModes: [{ AuthType: 'API_KEY' }], LogConfig: { LogLevel: 'ALL', CloudWatchLogsRoleArn: ROLE_ARN } },
      { AuthProviders: [{ AuthType: 'API_KEY' }], ConnectionAuthModes: [{ AuthType: 'API_KEY' }], DefaultPublishAuthModes: [{ AuthType: 'API_KEY' }], DefaultSubscribeAuthModes: [{ AuthType: 'API_KEY' }], LogConfig: { LogLevel: 'BAD', CloudWatchLogsRoleArn: ROLE_ARN } },
      { AuthProviders: [], ConnectionAuthModes: [], DefaultPublishAuthModes: [], DefaultSubscribeAuthModes: [] },
      { AuthProviders: [{ AuthType: 'API_KEY' }], ConnectionAuthModes: [], DefaultPublishAuthModes: [{ AuthType: 'API_KEY' }], DefaultSubscribeAuthModes: [{ AuthType: 'API_KEY' }] },
      { AuthProviders: [{ AuthType: 'BAD' }], ConnectionAuthModes: [{ AuthType: 'BAD' }], DefaultPublishAuthModes: [{ AuthType: 'BAD' }], DefaultSubscribeAuthModes: [{ AuthType: 'BAD' }] },
    ],
    Tags: [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:x', Value: 'v' }]],
  },
  [NS]: {
    Name: ['ns1', 'ns-1', 'ns_1', 'ns 1', '1ns', '', a(50), a(51)],
    PublishAuthModes: [[], [{ AuthType: 'API_KEY' }], [{ AuthType: 'AWS_IAM' }], [{ AuthType: 'API_KEY' }, { AuthType: 'API_KEY' }], [{ AuthType: 'BAD' }]],
    SubscribeAuthModes: [[], [{ AuthType: 'API_KEY' }], [{ AuthType: 'AWS_IAM' }], [{ AuthType: 'BAD' }]],
    CodeHandlers: CODES.filter((c) => !c.includes('request(')).concat([JS('return {};')]),
    HandlerConfigs: [
      {}, { OnPublish: { Behavior: 'CODE', Integration: { DataSourceName: 'ds1' } } }, { OnPublish: { Behavior: 'DIRECT', Integration: { DataSourceName: 'ds1' } } },
      { OnPublish: { Behavior: 'DIRECT', Integration: { DataSourceName: 'ds1', LambdaConfig: { InvokeType: 'EVENT' } } } },
      { OnPublish: { Behavior: 'DIRECT', Integration: { DataSourceName: 'nosuchds' } } }, { OnSubscribe: { Behavior: 'CODE', Integration: { DataSourceName: 'ds1' } } },
      { OnPublish: { Behavior: 'BAD', Integration: { DataSourceName: 'ds1' } } }, { OnPublish: { Behavior: 'CODE' } },
    ],
    Tags: [[{ Key: 'k', Value: 'v' }]],
  },
};

/** 必須で、外すと参照が崩れるだけのプロパティ（外す変異を作らない）。 */
const KEEP = new Set(['ApiId', 'MergedApiIdentifier', 'SourceApiIdentifier']);

function* gResource(template: any, id: string): Iterable<Mutant> {
  const r = template.Resources[id];
  const props: Props = r.Properties ?? {};
  const kind = (k: string) => `${r.Type.slice(AS.length)}.${k}`;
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

/** リソースを足す変異（スキーマ・データソース・リゾルバー・関数・キー・キャッシュ）。 */
function* gAdded(template: any): Iterable<Mutant> {
  const add = (kind: string, extra: Record<string, any>): Mutant => {
    const t = clone(template);
    Object.assign(t.Resources, clone(extra));
    return [kind, t];
  };
  const gql = idsOf(template, GQL).find((id) => (template.Resources[id].Properties?.ApiType ?? 'GRAPHQL') === 'GRAPHQL');
  if (gql) {
    const apiId = { 'Fn::GetAtt': [gql, 'ApiId'] };
    const schema = idsOf(template, SCHEMA)[0];
    const hasDs = idsOf(template, DS).some((d) => template.Resources[d].Properties?.Name === 'ds1');
    const ds = hasDs ? {} : { AddDs: { Type: DS, Properties: { ApiId: apiId, Name: 'ds1', Type: 'NONE' } } };
    const dsDep = hasDs ? idsOf(template, DS) : ['AddDs'];
    if (!schema) {
      for (const d of SCHEMAS.slice(0, 3)) yield add('added-schema', { AddSchema: { Type: SCHEMA, Properties: { ApiId: apiId, Definition: d } } });
    }
    const dep = [...(schema ? [schema] : []), ...dsDep];
    yield add('added-data-source', { ...ds, AddDs2: { Type: DS, Properties: { ApiId: apiId, Name: 'ds1', Type: 'NONE' }, DependsOn: dsDep } });
    yield add('added-resolver', { ...ds, AddRes: { Type: RESOLVER, Properties: { ApiId: apiId, TypeName: 'Query', FieldName: 'hi', DataSourceName: 'ds1', Runtime: RT, Code: JS('return {};') }, DependsOn: dep } });
    yield add('added-resolver', { ...ds, AddRes: { Type: RESOLVER, Properties: { ApiId: apiId, TypeName: 'Query', FieldName: 'hi', DataSourceName: 'ds1', RequestMappingTemplate: '{}', ResponseMappingTemplate: '$util.toJson($ctx.result)' }, DependsOn: dep } });
    yield add('added-resolver', {
      ...ds,
      AddFn: { Type: FUNCTION, Properties: { ApiId: apiId, Name: 'fn1', DataSourceName: 'ds1', Runtime: RT, Code: JS('return {};') }, DependsOn: dsDep },
      AddRes: { Type: RESOLVER, Properties: { ApiId: apiId, TypeName: 'Query', FieldName: 'hi', Kind: 'PIPELINE', Runtime: RT, Code: JS('return {};'), PipelineConfig: { Functions: [{ 'Fn::GetAtt': ['AddFn', 'FunctionId'] }] } }, DependsOn: [...dep, 'AddFn'] },
    });
    yield add('added-resolver', {
      ...ds,
      AddRes: { Type: RESOLVER, Properties: { ApiId: apiId, TypeName: 'Query', FieldName: 'hi', DataSourceName: 'ds1', Runtime: RT, Code: JS('return {};') }, DependsOn: dep },
      AddRes2: { Type: RESOLVER, Properties: { ApiId: apiId, TypeName: 'Query', FieldName: 'hi', DataSourceName: 'ds1', Runtime: RT, Code: JS('return {};') }, DependsOn: [...dep, 'AddRes'] },
    });
    yield add('added-function', { ...ds, AddFn: { Type: FUNCTION, Properties: { ApiId: apiId, Name: 'fn1', DataSourceName: 'ds1', FunctionVersion: '2018-05-29', RequestMappingTemplate: '{}', ResponseMappingTemplate: '$util.toJson($ctx.result)' }, DependsOn: dsDep } });
    yield add('added-api-key', { AddKey: { Type: KEY, Properties: { ApiId: apiId } } });
    yield add('added-api-key', { AddKey: { Type: KEY, Properties: { ApiId: apiId } }, AddKey2: { Type: KEY, Properties: { ApiId: apiId } } });
    if (idsOf(template, CACHE).length === 0) {
      yield add('added-cache', { AddCache: { Type: CACHE, Properties: { ApiId: apiId, Ttl: 60, ApiCachingBehavior: 'FULL_REQUEST_CACHING', Type: 'SMALL' } } });
    }
  }
  const ev = idsOf(template, EV_API)[0];
  if (ev) {
    const apiId = { 'Fn::GetAtt': [ev, 'ApiId'] };
    yield add('added-namespace', { AddNs: { Type: NS, Properties: { ApiId: apiId, Name: 'ns2' } } });
    yield add('added-namespace', { AddNs: { Type: NS, Properties: { ApiId: apiId, Name: 'ns2' } }, AddNs2: { Type: NS, Properties: { ApiId: apiId, Name: 'ns2' }, DependsOn: ['AddNs'] } });
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-appsync-';
const S3_HANDLER = 'the CloudFormation handler rejects this combination of an S3 location with inline content (or neither) before any AppSync call; the API input has no S3 location';

export const appsync: ApiFamily = {
  name: 'appsync',
  resourceTypes: TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  translationLoss: {},
  notApplicable: {
    [`${P}schema-definition-s3-exclusive`]: S3_HANDLER,
    [`${P}schema-definition-or-s3-required`]: S3_HANDLER,
    [`${P}fn-code-and-s3-location-exclusive`]: S3_HANDLER,
    [`${P}res-code-and-s3-location-exclusive`]: S3_HANDLER,
    [`${P}ns-code-handlers-s3-exclusive`]: S3_HANDLER,
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const res = pass.Resources ?? {};
    // 判定するリソースのうち、API 以外を先に（ルールの対象はたいていそちら）。API も 1 側面ずつ
    const isApi = (t: string) => t === GQL || t === EV_API;
    const ids = Object.keys(res).filter((k) => JUDGED.includes(res[k].Type)).sort((x, y) => Number(isApi(res[x].Type)) - Number(isApi(res[y].Type)) || x.localeCompare(y));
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
