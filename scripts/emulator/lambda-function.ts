/**
 * emulator-sweep の Lambda 関数ファミリー:
 *   AWS::Lambda::Function              -> CreateFunction（インラインの ZipFile は CloudFormation と同じく 1 ファイルの zip に
 *                                         する: python* は index.py、nodejs* は index.js）、続けて状態が Active になるのを待ち、
 *                                         ReservedConcurrentExecutions -> PutFunctionConcurrency、RecursiveLoop -> PutFunctionRecursionConfig、
 *                                         RuntimeManagementConfig -> PutRuntimeManagementConfig
 *   AWS::Lambda::Version               -> PublishVersion（+ ProvisionedConcurrencyConfig -> PutProvisionedConcurrencyConfig、
 *                                         RuntimePolicy -> PutRuntimeManagementConfig、どちらも Qualifier は発行された版）
 *   AWS::Lambda::Alias                 -> CreateAlias（RoutingConfig.AdditionalVersionWeights のリストは API の {版: 重み} の
 *                                         マップにする。同じ版が 2 つあれば後のものが残る = 写像で潰れる区別）
 *                                         + ProvisionedConcurrencyConfig -> PutProvisionedConcurrencyConfig
 *   AWS::Lambda::Permission            -> AddPermission（StatementId は呼び出しごとに振る）
 *   AWS::Lambda::EventInvokeConfig     -> PutFunctionEventInvokeConfig
 *   AWS::Lambda::LayerVersion          -> PublishLayerVersion
 *   AWS::Lambda::LayerVersionPermission -> AddLayerVersionPermission（LayerVersionArn を LayerName = 版を除いた ARN と
 *                                         VersionNumber に分ける。分けられない ARN は CloudFormation のハンドラの区別で、
 *                                         API の入力に書けないので inconclusive）
 *   AWS::Lambda::Url                   -> CreateFunctionUrlConfig（TargetFunctionArn -> FunctionName）
 *   AWS::Lambda::EventSourceMapping    -> CreateEventSourceMapping（SQS / Kinesis / DynamoDB ストリームと、ソースを作らない
 *                                         形だけ。Kafka の設定、SelfManagedEventSource は MapperError）
 * 読み戻しは GetFunctionConfiguration / GetFunction / GetFunctionConcurrency / GetAlias / GetPolicy /
 * GetFunctionEventInvokeConfig / GetLayerVersionByArn / GetLayerVersionPolicy / GetFunctionUrlConfig / GetEventSourceMapping、
 * 最後に全部消す。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを依存順（DependsOn と Ref / GetAtt / Fn::Sub、同順位は
 * 論理 ID 順）に 1 つずつ API に写して送り、Lambda のリソースのどれか 1 つが拒否されればスタックと同じく拒否とする。
 * 前提のリソースはテンプレートのとおりにエミュレータの中へ作る（失敗は判定ではなく inconclusive）:
 *   AWS::IAM::Role（AssumeRolePolicyDocument + Policies -> PutRolePolicy + ManagedPolicyArns -> AttachRolePolicy。
 *   エミュレータは CreateEventSourceMapping で実行ロールの権限を評価する）、AWS::SQS::Queue、AWS::SNS::Topic、
 *   AWS::S3::Bucket、AWS::Kinesis::Stream（ACTIVE まで待つ）、AWS::DynamoDB::Table（StreamArn を読む）。
 * 名前は CloudFormation の生成名と同じく呼び出しごとに一意にする（SQS は消した名前を 60 秒拒むので書かれた QueueName も
 * 振り直し、.fifo は残す）。関数・レイヤーの名前がテンプレートに書かれていれば、それは判定の対象なのでそのまま送る。
 *
 * bench/fixtures.sh の `cdkpf-fixtures-<アカウント>` バケット（バージョニング有効、lambda.amazonaws.com に読ませるポリシー、
 * 中身は bench/fixtures/）を指すコードやレイヤーは、エミュレータの中に同じバケットを作ってから送る。
 * 未知のプロパティ、それ以外の組み込み関数（{{resolve:...}} の動的参照を含む）、対象以外のリソースは MapperError。
 * 黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる。
 */
import { randomBytes } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTableCommand, DeleteTableCommand, DescribeTableCommand, DynamoDBClient } from '@aws-sdk/client-dynamodb';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AttachRolePolicyCommand, CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, DetachRolePolicyCommand, IAMClient, PutRolePolicyCommand,
} from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateStreamCommand, DeleteStreamCommand, DescribeStreamSummaryCommand, KinesisClient } from '@aws-sdk/client-kinesis';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AddLayerVersionPermissionCommand, AddPermissionCommand, CreateAliasCommand, CreateEventSourceMappingCommand, CreateFunctionCommand,
  CreateFunctionUrlConfigCommand, DeleteEventSourceMappingCommand, DeleteFunctionCommand, DeleteLayerVersionCommand, GetAliasCommand,
  GetEventSourceMappingCommand, GetFunctionCommand, GetFunctionConcurrencyCommand, GetFunctionConfigurationCommand,
  GetFunctionEventInvokeConfigCommand, GetFunctionUrlConfigCommand, GetLayerVersionByArnCommand, GetLayerVersionPolicyCommand,
  GetPolicyCommand, LambdaClient, PublishLayerVersionCommand, PublishVersionCommand, PutFunctionConcurrencyCommand,
  PutFunctionEventInvokeConfigCommand, PutFunctionRecursionConfigCommand, PutProvisionedConcurrencyConfigCommand,
  PutRuntimeManagementConfigCommand,
} from '@aws-sdk/client-lambda';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateBucketCommand, DeleteBucketCommand, PutBucketPolicyCommand, PutBucketVersioningCommand, PutObjectCommand, S3Client,
} from '@aws-sdk/client-s3';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTopicCommand, DeleteTopicCommand, SNSClient } from '@aws-sdk/client-sns';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateQueueCommand, DeleteQueueCommand, GetQueueAttributesCommand, SQSClient } from '@aws-sdk/client-sqs';
// eslint-disable-next-line import/no-extraneous-dependencies
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
// eslint-disable-next-line import/no-extraneous-dependencies
import { NodeHttpHandler } from '@smithy/node-http-handler';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- types and tokens

export const ROLE = 'AWS::IAM::Role';
export const FN = 'AWS::Lambda::Function';
export const VER = 'AWS::Lambda::Version';
export const ALIAS = 'AWS::Lambda::Alias';
export const PERM = 'AWS::Lambda::Permission';
export const EIC = 'AWS::Lambda::EventInvokeConfig';
export const LAYER = 'AWS::Lambda::LayerVersion';
export const LPERM = 'AWS::Lambda::LayerVersionPermission';
export const URL_T = 'AWS::Lambda::Url';
export const ESM = 'AWS::Lambda::EventSourceMapping';
const QUEUE = 'AWS::SQS::Queue';
const TOPIC = 'AWS::SNS::Topic';
const BUCKET = 'AWS::S3::Bucket';
const STREAM = 'AWS::Kinesis::Stream';
const TABLE = 'AWS::DynamoDB::Table';
const LAMBDA_TYPES = [FN, VER, ALIAS, PERM, EIC, LAYER, LPERM, URL_T, ESM];
const TYPES = [...LAMBDA_TYPES, ROLE, QUEUE, TOPIC, BUCKET, STREAM, TABLE];

/** Ref（'Ref'）と Fn::GetAtt で読める属性。作った時点で本物の値を入れる。 */
const ATTRS: Record<string, readonly string[]> = {
  [ROLE]: ['Ref', 'Arn', 'RoleId'],
  [FN]: ['Ref', 'Arn'],
  [VER]: ['Ref', 'Version', 'FunctionArn'],
  [ALIAS]: ['Ref', 'AliasArn'],
  [PERM]: [],
  [EIC]: [],
  [LAYER]: ['Ref', 'LayerVersionArn'],
  [LPERM]: [],
  [URL_T]: ['FunctionUrl', 'FunctionArn'],
  [ESM]: ['Ref', 'Id', 'EventSourceMappingArn'],
  [QUEUE]: ['Ref', 'Arn', 'QueueName', 'QueueUrl'],
  [TOPIC]: ['Ref', 'TopicArn', 'TopicName'],
  [BUCKET]: ['Ref', 'Arn'],
  [STREAM]: ['Ref', 'Arn'],
  [TABLE]: ['Ref', 'Arn', 'StreamArn'],
};

/** 呼び出し時に置き換える占位（toApiInput は接続を持たない）。 */
export const tok = (id: string, attr: string) => `«${id}.${attr}»`;
export const ACCOUNT_TOKEN = '«AWS::AccountId»';
export const REGION_TOKEN = '«AWS::Region»';
const TOKEN_RE = /«([^»]+)»/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

type Resources = Record<string, any>;

const PSEUDO: Record<string, string> = {
  'AWS::Region': REGION_TOKEN,
  'AWS::AccountId': ACCOUNT_TOKEN,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf-emulator',
};

function refTo(id: string, attr: string, res: Resources, where: string): string {
  const t = res[id]?.Type;
  if (t === undefined) throw new MapperError(`${where}: reference to ${id}, which is not a resource of the template`);
  if (!(ATTRS[t] ?? []).includes(attr)) throw new MapperError(`${where}: ${attr === 'Ref' ? 'Ref' : `Fn::GetAtt .${attr}`} of ${id} (${t}) is not mapped`);
  return tok(id, attr);
}

/** 文字列になる値: リテラル、擬似パラメータ、テンプレートのリソースへの Ref / GetAtt、Fn::Sub（文字列）、Fn::Join。 */
export function str(v: unknown, res: Resources, where: string): string {
  if (typeof v === 'string') {
    if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
    return v;
  }
  if (isObj(v) && Object.keys(v).length === 1) {
    if (typeof v.Ref === 'string') return PSEUDO[v.Ref] ?? refTo(v.Ref, 'Ref', res, where);
    const ga = v['Fn::GetAtt'];
    if (Array.isArray(ga) || typeof ga === 'string') {
      const [id, attr] = Array.isArray(ga) ? ga : String(ga).split('.');
      return refTo(String(id), String(attr), res, where);
    }
    if (typeof v['Fn::Sub'] === 'string') {
      return str(v['Fn::Sub'].replace(/\$\{([^}!][^}]*)\}/g, (_m: string, name: string) => {
        if (PSEUDO[name] !== undefined) return PSEUDO[name];
        const [id, attr] = name.includes('.') ? name.split('.') : [name, 'Ref'];
        return refTo(id, attr, res, where);
      }).replace(/\$\{!/g, '${'), res, where);
    }
    const j = v['Fn::Join'];
    if (Array.isArray(j) && j.length === 2 && typeof j[0] === 'string' && Array.isArray(j[1])) {
      return j[1].map((x: unknown, i: number) => str(x, res, `${where}[${i}]`)).join(j[0]);
    }
  }
  throw new MapperError(`${where}: not a mappable string: ${JSON.stringify(v)?.slice(0, 120)}`);
}

/** 数値（CloudFormation と同じく数字だけの文字列も受ける）。 */
export function num(v: unknown, where: string): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number literal: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean literal: ${JSON.stringify(v)}`);
}

/** 形の宣言: s 文字列、n 数値、b 真偽、sl 文字列リスト、smap 文字列マップ、{...} 入れ子、[spec] リスト、json 素の JSON。 */
type Spec = 's' | 'n' | 'b' | 'sl' | 'smap' | 'json' | { readonly [k: string]: Spec } | readonly [Spec];

function conv(v: unknown, spec: Spec, res: Resources, where: string): unknown {
  if (spec === 's') return str(v, res, where);
  if (spec === 'n') return num(v, where);
  if (spec === 'b') return bool(v, where);
  if (spec === 'json') return policyJson(v, res, where);
  if (spec === 'sl') {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => str(x, res, `${where}[${i}]`));
  }
  if (spec === 'smap') {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, str(x, res, `${where}.${k}`)]));
  }
  if (Array.isArray(spec)) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => conv(x, spec[0], res, `${where}[${i}]`));
  }
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  const fields = spec as Record<string, Spec>;
  only(v, Object.keys(fields), where);
  const out: Record<string, unknown> = {};
  for (const [k, s] of Object.entries(fields)) if (v[k] !== undefined) out[k] = conv(v[k], s, res, `${where}.${k}`);
  return out;
}

/** ポリシー文書など素の JSON（組み込み関数だけ解く）。 */
function policyJson(v: unknown, res: Resources, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => policyJson(x, res, `${where}[${i}]`));
  if (isObj(v)) {
    const k = Object.keys(v);
    if (k.length === 1 && (k[0] === 'Ref' || k[0].startsWith('Fn::'))) return str(v, res, where);
    return Object.fromEntries(Object.entries(v).map(([kk, x]) => [kk, policyJson(x, res, `${where}.${kk}`)]));
  }
  return v;
}

function tagMap(v: unknown, res: Resources, where: string): Record<string, string> {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  const out: Record<string, string> = {};
  v.forEach((t, i) => {
    if (!isObj(t)) throw new MapperError(`${where}[${i}]: not an object`);
    only(t, ['Key', 'Value'], `${where}[${i}]`);
    out[str(t.Key, res, `${where}[${i}].Key`)] = str(t.Value ?? '', res, `${where}[${i}].Value`);
  });
  return out;
}

/** CloudFormation の項目名 -> API の項目名がそのままのもの。 */
function pick(p: Record<string, any>, specs: Record<string, Spec>, res: Resources, where: string): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, s] of Object.entries(specs)) if (p[k] !== undefined) out[k] = conv(p[k], s, res, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- steps

export interface Step {
  readonly kind: 'role' | 'queue' | 'topic' | 'bucket' | 'stream' | 'table'
  | 'function' | 'version' | 'alias' | 'permission' | 'eic' | 'layer' | 'lperm' | 'url' | 'esm';
  readonly id: string;
  /** 主な API の入力（トークン入り）。 */
  readonly input: Record<string, any>;
  /** 続けて送る入力（PutFunctionConcurrency など、名前 -> 入力）。 */
  readonly extra?: Record<string, Record<string, any>>;
  /** 名前を呼び出しごとに振るか（テンプレートに名前が無い、または前提リソース）。 */
  readonly generatedName?: boolean;
}

const FN_SPEC: Record<string, Spec> = {
  FunctionName: 's', Role: 's', Runtime: 's', Handler: 's', Description: 's', Timeout: 'n', MemorySize: 'n',
  VpcConfig: { SubnetIds: 'sl', SecurityGroupIds: 'sl', Ipv6AllowedForDualStack: 'b' },
  PackageType: 's', DeadLetterConfig: { TargetArn: 's' }, Environment: { Variables: 'smap' },
  TracingConfig: { Mode: 's' }, Layers: 'sl',
  FileSystemConfigs: [{ Arn: 's', LocalMountPath: 's', S3FilesConfig: { DirectS3Read: 's' } }],
  CodeSigningConfigArn: 's', ImageConfig: { EntryPoint: 'sl', Command: 'sl', WorkingDirectory: 's' },
  Architectures: 'sl', EphemeralStorage: { Size: 'n' }, SnapStart: { ApplyOn: 's' },
  LoggingConfig: { LogFormat: 's', ApplicationLogLevel: 's', SystemLogLevel: 's', LogGroup: 's' },
  TenancyConfig: { TenantIsolationMode: 's' },
  CapacityProviderConfig: {
    LambdaManagedInstancesCapacityProviderConfig: { CapacityProviderArn: 's', PerExecutionEnvironmentMaxConcurrency: 'n', ExecutionEnvironmentMemoryGiBPerVCpu: 'n' },
  },
  DurableConfig: { KMSKeyArn: 's', ExecutionTimeout: 'n', RetentionPeriodInDays: 'n' },
  RuntimeConfig: { RuntimeArn: 's', RuntimeAlias: 's' },
  AcceleratorConfig: { AcceleratorMemorySize: 'n' },
};
const CODE_SPEC: Record<string, Spec> = {
  ZipFile: 's', S3Bucket: 's', S3Key: 's', S3ObjectVersion: 's', S3ObjectStorageMode: 's', ImageUri: 's', SourceKMSKeyArn: 's',
};

/** ZipFile を置くファイル名（CloudFormation のハンドラと同じ）。それ以外のランタイムは写せない。 */
export function zipFileName(runtime: string | undefined, where: string): string {
  if (runtime?.startsWith('python')) return 'index.py';
  if (runtime?.startsWith('nodejs')) return 'index.js';
  throw new MapperError(`${where}: an inline ZipFile is only mapped for python and nodejs runtimes (got ${JSON.stringify(runtime)})`);
}

function mapFunction(id: string, p: Record<string, any>, res: Resources): Step {
  const where = `${id}.Properties`;
  only(p, [...Object.keys(FN_SPEC), 'Code', 'KmsKeyArn', 'Tags', 'ReservedConcurrentExecutions', 'RecursiveLoop', 'RuntimeManagementConfig'], where);
  const input: Record<string, any> = pick(p, FN_SPEC, res, where);
  if (p.KmsKeyArn !== undefined) input.KMSKeyArn = str(p.KmsKeyArn, res, `${where}.KmsKeyArn`);
  if (p.Tags !== undefined) input.Tags = tagMap(p.Tags, res, `${where}.Tags`);
  if (p.Code !== undefined) {
    const code = conv(p.Code, CODE_SPEC, res, `${where}.Code`) as Record<string, any>;
    if (code.ZipFile !== undefined) {
      code.ZipFile = { name: zipFileName(input.Runtime, `${where}.Code.ZipFile`), text: code.ZipFile };
    }
    input.Code = code;
  }
  const extra: Record<string, Record<string, any>> = {};
  if (p.ReservedConcurrentExecutions !== undefined) extra.concurrency = { ReservedConcurrentExecutions: num(p.ReservedConcurrentExecutions, `${where}.ReservedConcurrentExecutions`) };
  if (p.RecursiveLoop !== undefined) extra.recursion = { RecursiveLoop: str(p.RecursiveLoop, res, `${where}.RecursiveLoop`) };
  if (p.RuntimeManagementConfig !== undefined) {
    extra.runtime = conv(p.RuntimeManagementConfig, { UpdateRuntimeOn: 's', RuntimeVersionArn: 's' }, res, `${where}.RuntimeManagementConfig`) as Record<string, any>;
  }
  return { kind: 'function', id, input, extra, generatedName: input.FunctionName === undefined };
}

function mapVersion(id: string, p: Record<string, any>, res: Resources): Step {
  const where = `${id}.Properties`;
  only(p, ['FunctionName', 'Description', 'CodeSha256', 'ProvisionedConcurrencyConfig', 'RuntimePolicy'], where);
  const input = pick(p, { FunctionName: 's', Description: 's', CodeSha256: 's' }, res, where);
  const extra: Record<string, Record<string, any>> = {};
  if (p.ProvisionedConcurrencyConfig !== undefined) {
    extra.provisioned = conv(p.ProvisionedConcurrencyConfig, { ProvisionedConcurrentExecutions: 'n' }, res, `${where}.ProvisionedConcurrencyConfig`) as Record<string, any>;
  }
  if (p.RuntimePolicy !== undefined) extra.runtime = conv(p.RuntimePolicy, { UpdateRuntimeOn: 's', RuntimeVersionArn: 's' }, res, `${where}.RuntimePolicy`) as Record<string, any>;
  return { kind: 'version', id, input, extra };
}

function mapAlias(id: string, p: Record<string, any>, res: Resources): Step {
  const where = `${id}.Properties`;
  only(p, ['FunctionName', 'FunctionVersion', 'Name', 'Description', 'RoutingConfig', 'ProvisionedConcurrencyConfig'], where);
  const input = pick(p, { FunctionName: 's', FunctionVersion: 's', Name: 's', Description: 's' }, res, where);
  if (p.RoutingConfig !== undefined) {
    const rc = conv(p.RoutingConfig, { AdditionalVersionWeights: [{ FunctionVersion: 's', FunctionWeight: 'n' }] }, res, `${where}.RoutingConfig`) as any;
    const out: Record<string, unknown> = {};
    if (rc.AdditionalVersionWeights !== undefined) {
      out.AdditionalVersionWeights = Object.fromEntries(rc.AdditionalVersionWeights.map((w: any) => [w.FunctionVersion, w.FunctionWeight]));
    }
    input.RoutingConfig = out;
  }
  const extra: Record<string, Record<string, any>> = {};
  if (p.ProvisionedConcurrencyConfig !== undefined) {
    extra.provisioned = conv(p.ProvisionedConcurrencyConfig, { ProvisionedConcurrentExecutions: 'n' }, res, `${where}.ProvisionedConcurrencyConfig`) as Record<string, any>;
  }
  return { kind: 'alias', id, input, extra };
}

const PERM_SPEC: Record<string, Spec> = {
  FunctionName: 's', Action: 's', Principal: 's', SourceArn: 's', SourceAccount: 's', EventSourceToken: 's',
  FunctionUrlAuthType: 's', PrincipalOrgID: 's', InvokedViaFunctionUrl: 'b',
};
const EIC_SPEC: Record<string, Spec> = {
  FunctionName: 's', Qualifier: 's', MaximumEventAgeInSeconds: 'n', MaximumRetryAttempts: 'n',
  DestinationConfig: { OnSuccess: { Destination: 's' }, OnFailure: { Destination: 's' } },
};
const LAYER_SPEC: Record<string, Spec> = {
  LayerName: 's', Description: 's', LicenseInfo: 's', CompatibleRuntimes: 'sl', CompatibleArchitectures: 'sl',
  Content: { S3Bucket: 's', S3Key: 's', S3ObjectVersion: 's', S3ObjectStorageMode: 's' },
};
const URL_SPEC: Record<string, Spec> = {
  Qualifier: 's', AuthType: 's', InvokeMode: 's',
  Cors: { AllowCredentials: 'b', AllowHeaders: 'sl', AllowMethods: 'sl', AllowOrigins: 'sl', ExposeHeaders: 'sl', MaxAge: 'n' },
};
const ESM_SPEC: Record<string, Spec> = {
  FunctionName: 's', EventSourceArn: 's', Enabled: 'b', BatchSize: 'n', FilterCriteria: { Filters: [{ Pattern: 's' }] },
  MetricsConfig: { Metrics: 'sl' }, LoggingConfig: { SystemLogLevel: 's' }, ScalingConfig: { MaximumConcurrency: 'n' },
  MaximumBatchingWindowInSeconds: 'n', ParallelizationFactor: 'n', StartingPosition: 's',
  DestinationConfig: { OnFailure: { Destination: 's' }, OnSuccess: { Destination: 's' } },
  MaximumRecordAgeInSeconds: 'n', BisectBatchOnFunctionError: 'b', MaximumRetryAttempts: 'n', TumblingWindowInSeconds: 'n',
  Topics: 'sl', Queues: 'sl', SourceAccessConfigurations: [{ Type: 's', URI: 's' }], FunctionResponseTypes: 'sl',
  DocumentDBEventSourceConfig: { DatabaseName: 's', CollectionName: 's', FullDocument: 's' },
  ProvisionedPollerConfig: { MinimumPollers: 'n', MaximumPollers: 'n', PollerGroupName: 's' },
};

function mapLambda(type: string, id: string, p: Record<string, any>, res: Resources): Step {
  const where = `${id}.Properties`;
  switch (type) {
    case FN: return mapFunction(id, p, res);
    case VER: return mapVersion(id, p, res);
    case ALIAS: return mapAlias(id, p, res);
    case PERM:
      only(p, Object.keys(PERM_SPEC), where);
      return { kind: 'permission', id, input: pick(p, PERM_SPEC, res, where) };
    case EIC:
      only(p, Object.keys(EIC_SPEC), where);
      return { kind: 'eic', id, input: pick(p, EIC_SPEC, res, where) };
    case LAYER: {
      only(p, Object.keys(LAYER_SPEC), where);
      const input = pick(p, LAYER_SPEC, res, where);
      return { kind: 'layer', id, input, generatedName: input.LayerName === undefined };
    }
    case LPERM:
      only(p, ['LayerVersionArn', 'Action', 'Principal', 'OrganizationId'], where);
      return { kind: 'lperm', id, input: pick(p, { LayerVersionArn: 's', Action: 's', Principal: 's', OrganizationId: 's' }, res, where) };
    case URL_T: {
      only(p, ['TargetFunctionArn', ...Object.keys(URL_SPEC)], where);
      const input = pick(p, URL_SPEC, res, where);
      if (p.TargetFunctionArn !== undefined) input.FunctionName = str(p.TargetFunctionArn, res, `${where}.TargetFunctionArn`);
      return { kind: 'url', id, input };
    }
    default: {
      only(p, [...Object.keys(ESM_SPEC), 'KmsKeyArn', 'Tags', 'StartingPositionTimestamp'], where);
      const input = pick(p, ESM_SPEC, res, where);
      if (p.KmsKeyArn !== undefined) input.KMSKeyArn = str(p.KmsKeyArn, res, `${where}.KmsKeyArn`);
      if (p.Tags !== undefined) input.Tags = tagMap(p.Tags, res, `${where}.Tags`);
      // API は timestamp 型（秒）。SDK に Date で渡す。JSON に落とすときは数値（秒）に戻す
      if (p.StartingPositionTimestamp !== undefined) input.StartingPositionTimestamp = num(p.StartingPositionTimestamp, `${where}.StartingPositionTimestamp`);
      return { kind: 'esm', id, input };
    }
  }
}

function mapPrereq(type: string, id: string, p: Record<string, any>, res: Resources): Step {
  const where = `${id}.Properties`;
  switch (type) {
    case ROLE: {
      only(p, ['AssumeRolePolicyDocument', 'Policies', 'ManagedPolicyArns', 'RoleName', 'Path', 'Description'], where);
      const input = pick(p, { AssumeRolePolicyDocument: 'json', Policies: [{ PolicyName: 's', PolicyDocument: 'json' }], ManagedPolicyArns: 'sl', Path: 's', Description: 's' }, res, where);
      return { kind: 'role', id, input, generatedName: true };
    }
    case QUEUE: {
      only(p, ['QueueName', 'FifoQueue', 'ContentBasedDeduplication', 'VisibilityTimeout', 'MessageRetentionPeriod'], where);
      const input = pick(p, { FifoQueue: 'b', ContentBasedDeduplication: 'b', VisibilityTimeout: 'n', MessageRetentionPeriod: 'n' }, res, where);
      if (p.QueueName !== undefined && str(p.QueueName, res, `${where}.QueueName`).endsWith('.fifo') && input.FifoQueue !== true) {
        throw new MapperError(`${where}: a .fifo QueueName without FifoQueue`);
      }
      return { kind: 'queue', id, input, generatedName: true };
    }
    case TOPIC:
      only(p, ['TopicName', 'FifoTopic', 'ContentBasedDeduplication'], where);
      return { kind: 'topic', id, input: pick(p, { FifoTopic: 'b', ContentBasedDeduplication: 'b' }, res, where), generatedName: true };
    case BUCKET:
      only(p, ['BucketName', 'VersioningConfiguration'], where);
      return { kind: 'bucket', id, input: pick(p, { VersioningConfiguration: { Status: 's' } }, res, where), generatedName: true };
    case STREAM:
      only(p, ['Name', 'ShardCount', 'StreamModeDetails', 'RetentionPeriodHours'], where);
      return { kind: 'stream', id, input: pick(p, { ShardCount: 'n', StreamModeDetails: { StreamMode: 's' } }, res, where), generatedName: true };
    default: {
      only(p, ['TableName', 'BillingMode', 'AttributeDefinitions', 'KeySchema', 'StreamSpecification', 'ProvisionedThroughput'], where);
      const input = pick(p, {
        BillingMode: 's', AttributeDefinitions: [{ AttributeName: 's', AttributeType: 's' }], KeySchema: [{ AttributeName: 's', KeyType: 's' }],
        StreamSpecification: { StreamViewType: 's' }, ProvisionedThroughput: { ReadCapacityUnits: 'n', WriteCapacityUnits: 'n' },
      }, res, where);
      return { kind: 'table', id, input, generatedName: true };
    }
  }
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
  for (const m of s.matchAll(/\$\{([^}!.]+)[.}]/g)) out.add(m[1]);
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
  if (!Object.values(res).some((r: any) => LAMBDA_TYPES.includes(r.Type))) throw new MapperError('no Lambda resource in the template');
  return order(res).map((id): Step => {
    const r = res[id];
    only(r, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], id);
    const p = r.Properties ?? {};
    if (!isObj(p)) throw new MapperError(`${id}.Properties: not an object`);
    return LAMBDA_TYPES.includes(r.Type) ? mapLambda(r.Type, id, p, res) : mapPrereq(r.Type, id, p, res);
  });
}

/** JSONL・比較用: Code.ZipFile は {name, text} のまま、それ以外もそのまま。 */
export const canonical = (steps: unknown) => canonicalJson(steps);

// ---------------------------------------------------------------- emulator call

interface Clients {
  lambda: LambdaClient; iam: IAMClient; sts: STSClient; sqs: SQSClient; sns: SNSClient; s3: S3Client; kinesis: KinesisClient; ddb: DynamoDBClient;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      lambda: new LambdaClient(clientConfig(conn)),
      iam: new IAMClient(clientConfig(conn)),
      sts: new STSClient(clientConfig(conn)),
      sqs: new SQSClient(clientConfig(conn)),
      sns: new SNSClient(clientConfig(conn)),
      s3: new S3Client({ ...clientConfig(conn), forcePathStyle: true }),
      // Kinesis の SDK は既定で HTTP/2 を話し、エミュレータの TLS が ALPN で断る（scripts/emulator/kinesis-stream.ts と同じ対処）
      kinesis: new KinesisClient({ ...clientConfig(conn), requestHandler: new NodeHttpHandler(clientConfig(conn).requestHandler) }),
      ddb: new DynamoDBClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

const FIXTURES = path.join(__dirname, '..', '..', 'bench', 'fixtures');
const fixtureBucket = (acct: string) => `cdkpf-fixtures-${acct}`;

const setup = new WeakMap<EmulatorConnection, Promise<string>>();
/** アカウント ID を読み、bench/fixtures.sh と同じ形のフィクスチャ バケットを作る（接続ごとに 1 度）。 */
function prepare(conn: EmulatorConnection): Promise<string> {
  let a = setup.get(conn);
  if (!a) {
    a = (async () => {
      const c = clients(conn);
      const acct = (await c.sts.send(new GetCallerIdentityCommand({}))).Account!;
      const b = fixtureBucket(acct);
      await c.s3.send(new CreateBucketCommand({ Bucket: b })).catch((e) => { if (!/BucketAlready/.test(String(e?.name ?? ''))) throw e; });
      await c.s3.send(new PutBucketVersioningCommand({ Bucket: b, VersioningConfiguration: { Status: 'Enabled' } }));
      await c.s3.send(new PutBucketPolicyCommand({
        Bucket: b,
        Policy: JSON.stringify({
          Version: '2012-10-17',
          Statement: [{ Sid: 'lambda', Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: ['s3:GetObject', 's3:GetObjectVersion'], Resource: `arn:aws:s3:::${b}/*` }],
        }),
      }));
      for (const f of fs.readdirSync(FIXTURES).filter((x) => x.endsWith('.zip'))) {
        await c.s3.send(new PutObjectCommand({ Bucket: b, Key: f, Body: fs.readFileSync(path.join(FIXTURES, f)) }));
      }
      return acct;
    })().catch((e) => { setup.delete(conn); throw e; });
    setup.set(conn, a);
  }
  return a;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rand = () => randomBytes(4).toString('hex');

type Made = Record<string, Record<string, string>>;

export function substitute(s: string, acct: string, region: string, made: Made): string {
  return s.replace(TOKEN_RE, (m: string, key: string) => {
    if (key === 'AWS::AccountId') return acct;
    if (key === 'AWS::Region') return region;
    const dot = key.lastIndexOf('.');
    return made[key.slice(0, dot)]?.[key.slice(dot + 1)] ?? m;
  });
}

function subst(v: unknown, acct: string, region: string, made: Made): any {
  if (typeof v === 'string') return substitute(v, acct, region, made);
  if (Array.isArray(v)) return v.map((x) => subst(x, acct, region, made));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [substitute(k, acct, region, made), subst(x, acct, region, made)]));
  return v;
}

/** 往復の比較用に、送った関数の入力を GetFunctionConfiguration の形に寄せる（Code / Tags / Publish は別に見る）。 */
export function functionView(sent: Record<string, any>): Record<string, any> {
  const { Code: _c, Tags: _t, FunctionName: _n, Layers, ImageConfig, ...rest } = sent;
  const v: Record<string, any> = { ...rest };
  if (Layers !== undefined) v.Layers = Layers.map((Arn: string) => ({ Arn }));
  if (ImageConfig !== undefined) v.ImageConfigResponse = { ImageConfig };
  return v;
}

/** 名前・ARN つきの関数名（name / name:qualifier / ARN）から GetPolicy 用の FunctionName と Qualifier。 */
export function splitQualifier(fn: string): { FunctionName: string; Qualifier?: string } {
  const arn = /^(arn:[^:]+:lambda:[^:]+:\d{12}:function:[^:]+)(?::(.+))?$/.exec(fn);
  if (arn) return { FunctionName: arn[1], ...(arn[2] ? { Qualifier: arn[2] } : {}) };
  const m = /^([^:]+):([^:]+)$/.exec(fn);
  if (m && !/^\d{12}$/.test(m[1])) return { FunctionName: m[1], Qualifier: m[2] };
  return { FunctionName: fn };
}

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
  /** テンプレートの Lambda リソースへの呼び出し。拒否なら EmulatorOutcome、受理なら undefined。 */
  const judged = async (stage: string, f: () => Promise<unknown>): Promise<EmulatorOutcome | undefined> => {
    try {
      await f();
      return undefined;
    } catch (e) {
      const se = serviceError(e);
      if (!se) return inconclusive(stage, e);
      if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      if (se.status >= 500) return { outcome: 'inconclusive', stage, errorCode: se.code, errorMessage: se.message };
      return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
    }
  };
  /** 前提リソースの呼び出し。失敗は判定ではない。 */
  const prereq = async (stage: string, f: () => Promise<unknown>): Promise<EmulatorOutcome | undefined> => {
    try {
      await f();
      return undefined;
    } catch (e) {
      return inconclusive(stage, e);
    }
  };
  let acct: string;
  try {
    acct = await prepare(conn);
  } catch (e) {
    return inconclusive('prepare', e);
  }
  const region = conn.region;
  const made: Made = {};
  const sent: Record<string, Record<string, any>> = {};
  const cleanup: (() => Promise<unknown>)[] = [];
  const S = (v: unknown) => subst(v, acct, region, made);
  try {
    for (const s of steps) {
      const name = `cdkpf-${s.id}-${rand()}`.slice(0, 60);
      let r: EmulatorOutcome | undefined;
      switch (s.kind) {
        case 'role': {
          const i = S(s.input);
          r = await prereq(`${s.id} create-role`, async () => {
            const got = await c.iam.send(new CreateRoleCommand({
              RoleName: name, AssumeRolePolicyDocument: JSON.stringify(i.AssumeRolePolicyDocument), Path: i.Path, Description: i.Description,
            }));
            cleanup.push(() => c.iam.send(new DeleteRoleCommand({ RoleName: name })));
            made[s.id] = { Ref: name, Arn: got.Role!.Arn!, RoleId: got.Role!.RoleId! };
            for (const pol of i.Policies ?? []) {
              await c.iam.send(new PutRolePolicyCommand({ RoleName: name, PolicyName: pol.PolicyName, PolicyDocument: JSON.stringify(pol.PolicyDocument) }));
              cleanup.push(() => c.iam.send(new DeleteRolePolicyCommand({ RoleName: name, PolicyName: pol.PolicyName })));
            }
            for (const arn of i.ManagedPolicyArns ?? []) {
              await c.iam.send(new AttachRolePolicyCommand({ RoleName: name, PolicyArn: arn }));
              cleanup.push(() => c.iam.send(new DetachRolePolicyCommand({ RoleName: name, PolicyArn: arn })));
            }
          });
          break;
        }
        case 'queue': {
          const i = S(s.input);
          const qn = i.FifoQueue ? `${name}.fifo` : name;
          const attributes: Record<string, string> = {};
          for (const [k, v] of Object.entries(i)) attributes[k] = String(v);
          r = await prereq(`${s.id} create-queue`, async () => {
            const url = (await c.sqs.send(new CreateQueueCommand({ QueueName: qn, Attributes: attributes }))).QueueUrl!;
            cleanup.push(() => c.sqs.send(new DeleteQueueCommand({ QueueUrl: url })));
            const arn = (await c.sqs.send(new GetQueueAttributesCommand({ QueueUrl: url, AttributeNames: ['QueueArn'] }))).Attributes!.QueueArn!;
            made[s.id] = { Ref: url, QueueUrl: url, Arn: arn, QueueName: qn };
          });
          break;
        }
        case 'topic': {
          const i = S(s.input);
          const tn = i.FifoTopic ? `${name}.fifo` : name;
          const attributes: Record<string, string> = {};
          for (const [k, v] of Object.entries(i)) attributes[k] = String(v);
          r = await prereq(`${s.id} create-topic`, async () => {
            const arn = (await c.sns.send(new CreateTopicCommand({ Name: tn, Attributes: attributes }))).TopicArn!;
            cleanup.push(() => c.sns.send(new DeleteTopicCommand({ TopicArn: arn })));
            made[s.id] = { Ref: arn, TopicArn: arn, TopicName: tn };
          });
          break;
        }
        case 'bucket': {
          const i = S(s.input);
          r = await prereq(`${s.id} create-bucket`, async () => {
            const bn = name.toLowerCase();
            await c.s3.send(new CreateBucketCommand({ Bucket: bn }));
            cleanup.push(() => c.s3.send(new DeleteBucketCommand({ Bucket: bn })));
            if (i.VersioningConfiguration) await c.s3.send(new PutBucketVersioningCommand({ Bucket: bn, VersioningConfiguration: i.VersioningConfiguration }));
            made[s.id] = { Ref: bn, Arn: `arn:aws:s3:::${bn}` };
          });
          break;
        }
        case 'stream': {
          const i = S(s.input);
          r = await prereq(`${s.id} create-stream`, async () => {
            // CloudFormation は StreamModeDetails が無ければ PROVISIONED（scripts/emulator/kinesis-stream.ts）
            const mode = i.StreamModeDetails?.StreamMode ?? 'PROVISIONED';
            await c.kinesis.send(new CreateStreamCommand({
              StreamName: name, StreamModeDetails: { StreamMode: mode }, ...(mode === 'PROVISIONED' ? { ShardCount: i.ShardCount ?? 1 } : {}),
            }));
            cleanup.push(() => c.kinesis.send(new DeleteStreamCommand({ StreamName: name, EnforceConsumerDeletion: true })));
            let arn = '';
            for (let k = 0; k < 120; k++) {
              const d = (await c.kinesis.send(new DescribeStreamSummaryCommand({ StreamName: name }))).StreamDescriptionSummary!;
              arn = d.StreamARN!;
              if (d.StreamStatus === 'ACTIVE') break;
              await sleep(250);
            }
            made[s.id] = { Ref: name, Arn: arn };
          });
          break;
        }
        case 'table': {
          const i = S(s.input);
          r = await prereq(`${s.id} create-table`, async () => {
            const spec = i.StreamSpecification ? { StreamEnabled: true, StreamViewType: i.StreamSpecification.StreamViewType } : undefined;
            const { StreamSpecification: _s, ...rest } = i;
            await c.ddb.send(new CreateTableCommand({ TableName: name, ...rest, ...(spec ? { StreamSpecification: spec } : {}) } as any));
            cleanup.push(() => c.ddb.send(new DeleteTableCommand({ TableName: name })));
            let d: any;
            for (let k = 0; k < 120; k++) {
              d = (await c.ddb.send(new DescribeTableCommand({ TableName: name }))).Table;
              if (d?.TableStatus === 'ACTIVE') break;
              await sleep(250);
            }
            made[s.id] = { Ref: name, Arn: d.TableArn, StreamArn: d.LatestStreamArn ?? '' };
          });
          break;
        }
        case 'function': {
          const i = S(s.input);
          const fname = s.generatedName ? name : i.FunctionName;
          if (!s.generatedName) await c.lambda.send(new DeleteFunctionCommand({ FunctionName: fname })).catch(() => undefined);
          const code = i.Code === undefined ? undefined : { ...i.Code };
          if (code?.ZipFile !== undefined) code.ZipFile = zipOne(code.ZipFile.name, code.ZipFile.text);
          let arn = '';
          r = await judged(`${s.id} create-function`, async () => {
            arn = (await c.lambda.send(new CreateFunctionCommand({ ...i, FunctionName: fname, Code: code }))).FunctionArn!;
          });
          if (r) break;
          cleanup.push(() => c.lambda.send(new DeleteFunctionCommand({ FunctionName: fname })));
          made[s.id] = { Ref: fname, Arn: arn };
          sent[s.id] = { ...i, FunctionName: fname };
          // CloudFormation は Active まで待つ（CapacityProviderConfig つきは ActiveNonInvocable で止まる）。Failed はスタックの失敗
          let cfg: any;
          for (let k = 0; k < 120; k++) {
            cfg = await c.lambda.send(new GetFunctionConfigurationCommand({ FunctionName: fname })).catch(() => undefined);
            if (cfg?.State && cfg.State !== 'Pending') break;
            await sleep(250);
          }
          if (cfg?.State === 'Failed') { r = { outcome: 'rejected', errorCode: String(cfg.StateReasonCode ?? 'Failed'), errorMessage: String(cfg.StateReason ?? '') }; break; }
          if (cfg?.State !== 'Active' && cfg?.State !== 'ActiveNonInvocable') { r = { outcome: 'inconclusive', stage: `${s.id} wait-active`, errorMessage: `state ${cfg?.State}` }; break; }
          const x = S(s.extra ?? {});
          if (x.concurrency) r = await judged(`${s.id} put-function-concurrency`, () => c.lambda.send(new PutFunctionConcurrencyCommand({ FunctionName: fname, ...x.concurrency })));
          if (!r && x.recursion) r = await judged(`${s.id} put-function-recursion-config`, () => c.lambda.send(new PutFunctionRecursionConfigCommand({ FunctionName: fname, ...x.recursion })));
          if (!r && x.runtime) r = await judged(`${s.id} put-runtime-management-config`, () => c.lambda.send(new PutRuntimeManagementConfigCommand({ FunctionName: fname, ...x.runtime })));
          break;
        }
        case 'version': {
          const i = S(s.input);
          let v: any;
          r = await judged(`${s.id} publish-version`, async () => { v = await c.lambda.send(new PublishVersionCommand(i as any)); });
          if (r) break;
          made[s.id] = { Ref: v.FunctionArn, Version: v.Version, FunctionArn: v.FunctionArn.replace(/:[^:]+$/, '') };
          sent[s.id] = i;
          const x = S(s.extra ?? {});
          if (x.provisioned) {
            r = await judged(`${s.id} put-provisioned-concurrency-config`, () => c.lambda.send(new PutProvisionedConcurrencyConfigCommand({
              FunctionName: i.FunctionName, Qualifier: v.Version, ...x.provisioned,
            })));
          }
          if (!r && x.runtime) {
            r = await judged(`${s.id} put-runtime-management-config`, () => c.lambda.send(new PutRuntimeManagementConfigCommand({
              FunctionName: i.FunctionName, Qualifier: v.Version, ...x.runtime,
            })));
          }
          break;
        }
        case 'alias': {
          const i = S(s.input);
          let a: any;
          r = await judged(`${s.id} create-alias`, async () => { a = await c.lambda.send(new CreateAliasCommand(i as any)); });
          if (r) break;
          made[s.id] = { Ref: a.AliasArn, AliasArn: a.AliasArn };
          sent[s.id] = i;
          const x = S(s.extra ?? {});
          if (x.provisioned) {
            r = await judged(`${s.id} put-provisioned-concurrency-config`, () => c.lambda.send(new PutProvisionedConcurrencyConfigCommand({
              FunctionName: i.FunctionName, Qualifier: i.Name, ...x.provisioned,
            })));
          }
          break;
        }
        case 'permission': {
          const i = { StatementId: `cdkpf-${s.id}-${rand()}`, ...S(s.input) };
          r = await judged(`${s.id} add-permission`, () => c.lambda.send(new AddPermissionCommand(i as any)));
          if (!r) sent[s.id] = i;
          break;
        }
        case 'eic': {
          const i = S(s.input);
          r = await judged(`${s.id} put-function-event-invoke-config`, () => c.lambda.send(new PutFunctionEventInvokeConfigCommand(i as any)));
          if (!r) sent[s.id] = i;
          break;
        }
        case 'layer': {
          const i = S(s.input);
          if (s.generatedName) i.LayerName = name;
          let l: any;
          r = await judged(`${s.id} publish-layer-version`, async () => { l = await c.lambda.send(new PublishLayerVersionCommand(i as any)); });
          if (r) break;
          cleanup.push(() => c.lambda.send(new DeleteLayerVersionCommand({ LayerName: i.LayerName, VersionNumber: l.Version })));
          made[s.id] = { Ref: l.LayerVersionArn, LayerVersionArn: l.LayerVersionArn };
          sent[s.id] = { ...i, LayerVersionArn: l.LayerVersionArn };
          break;
        }
        case 'lperm': {
          const { LayerVersionArn, ...rest } = S(s.input);
          const m = /^(.+):(\d+)$/.exec(String(LayerVersionArn ?? ''));
          if (!m) { r = { outcome: 'inconclusive', stage: `${s.id} layer-version-arn`, errorMessage: `LayerVersionArn without a version number: ${LayerVersionArn}` }; break; }
          const i = { LayerName: m[1], VersionNumber: Number(m[2]), StatementId: `cdkpf-${s.id}-${rand()}`, ...rest };
          r = await judged(`${s.id} add-layer-version-permission`, () => c.lambda.send(new AddLayerVersionPermissionCommand(i as any)));
          if (!r) sent[s.id] = i;
          break;
        }
        case 'url': {
          const i = S(s.input);
          let u: any;
          r = await judged(`${s.id} create-function-url-config`, async () => { u = await c.lambda.send(new CreateFunctionUrlConfigCommand(i as any)); });
          if (r) break;
          made[s.id] = { FunctionUrl: u.FunctionUrl, FunctionArn: u.FunctionArn };
          sent[s.id] = i;
          break;
        }
        case 'esm': {
          const i = S(s.input);
          const input = i.StartingPositionTimestamp === undefined ? i : { ...i, StartingPositionTimestamp: new Date(i.StartingPositionTimestamp * 1000) };
          let e: any;
          r = await judged(`${s.id} create-event-source-mapping`, async () => { e = await c.lambda.send(new CreateEventSourceMappingCommand(input as any)); });
          if (r) break;
          // Creating のうちは DeleteEventSourceMapping が ResourceInUseException で断られ、消し損ねたマッピングは関数を消しても残って
          // アカウントの上限（エミュレータは 1000）を食い潰す。断られる間は待って消し直す
          cleanup.push(async () => {
            for (let k = 0; k < 120; k++) {
              try { return await c.lambda.send(new DeleteEventSourceMappingCommand({ UUID: e.UUID })); } catch (err: any) {
                if (err?.name !== 'ResourceInUseException') throw err;
                await sleep(250);
              }
            }
            return undefined;
          });
          made[s.id] = { Ref: e.UUID, Id: e.UUID, EventSourceMappingArn: e.EventSourceMappingArn ?? '' };
          sent[s.id] = { ...i, UUID: e.UUID };
          break;
        }
      }
      if (r) return r;
    }
    // 往復
    const mismatches: string[] = [];
    const cmp = (id: string, a: unknown, b: unknown) => mismatches.push(...subsetMismatches(canonicalJson(a), canonicalJson(b), `${id}.`));
    try {
      for (const s of steps) {
        const i = sent[s.id];
        if (!i) continue;
        if (s.kind === 'function') {
          const { $metadata: _m, ...cfg } = await c.lambda.send(new GetFunctionConfigurationCommand({ FunctionName: i.FunctionName }));
          cmp(s.id, functionView(i), cfg);
          if (i.Tags) cmp(s.id, { Tags: i.Tags }, { Tags: (await c.lambda.send(new GetFunctionCommand({ FunctionName: i.FunctionName }))).Tags ?? {} });
          const x = S(s.extra ?? {});
          if (x.concurrency) {
            const got = await c.lambda.send(new GetFunctionConcurrencyCommand({ FunctionName: i.FunctionName }));
            cmp(s.id, x.concurrency, { ReservedConcurrentExecutions: got.ReservedConcurrentExecutions });
          }
        } else if (s.kind === 'version') {
          if (i.Description !== undefined) {
            const cfg = await c.lambda.send(new GetFunctionConfigurationCommand({ FunctionName: i.FunctionName, Qualifier: made[s.id].Version }));
            cmp(s.id, { Description: i.Description }, { Description: cfg.Description });
          }
        } else if (s.kind === 'alias') {
          const { $metadata: _m, ...got } = await c.lambda.send(new GetAliasCommand({ FunctionName: i.FunctionName, Name: i.Name }));
          const { FunctionName: _f, ...view } = i;
          cmp(s.id, view, got);
        } else if (s.kind === 'permission') {
          const pol = JSON.parse((await c.lambda.send(new GetPolicyCommand(splitQualifier(i.FunctionName)))).Policy ?? '{}');
          if (!(pol.Statement ?? []).some((x: any) => x.Sid === i.StatementId)) mismatches.push(`${s.id}: statement ${i.StatementId} missing in GetPolicy`);
        } else if (s.kind === 'eic') {
          const { $metadata: _m, ...got } = await c.lambda.send(new GetFunctionEventInvokeConfigCommand({ FunctionName: i.FunctionName, Qualifier: i.Qualifier }));
          const { FunctionName: _f, Qualifier: _q, ...view } = i;
          cmp(s.id, view, got);
        } else if (s.kind === 'layer') {
          const { $metadata: _m, ...got } = await c.lambda.send(new GetLayerVersionByArnCommand({ Arn: i.LayerVersionArn }));
          const { LayerName: _n, Content: _c, LayerVersionArn: _a, ...view } = i;
          cmp(s.id, view, got);
        } else if (s.kind === 'lperm') {
          const pol = JSON.parse((await c.lambda.send(new GetLayerVersionPolicyCommand({ LayerName: i.LayerName, VersionNumber: i.VersionNumber }))).Policy ?? '{}');
          if (!(pol.Statement ?? []).some((x: any) => x.Sid === i.StatementId)) mismatches.push(`${s.id}: statement ${i.StatementId} missing in GetLayerVersionPolicy`);
        } else if (s.kind === 'url') {
          const { $metadata: _m, ...got } = await c.lambda.send(new GetFunctionUrlConfigCommand({ FunctionName: i.FunctionName, Qualifier: i.Qualifier }));
          const { FunctionName: _f, Qualifier: _q, ...view } = i;
          cmp(s.id, view, got);
        } else if (s.kind === 'esm') {
          const { $metadata: _m, ...got } = await c.lambda.send(new GetEventSourceMappingCommand({ UUID: i.UUID }));
          const { FunctionName: _f, Tags: _t, StartingPositionTimestamp: _ts, UUID: _u, Enabled: _e, ...view } = i;
          cmp(s.id, view, got);
        }
      }
    } catch (e) {
      return inconclusive('read-back', e);
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異させる対象: pass と fail で違う Lambda リソース（無ければ Lambda リソース全部）。 */
export function targetsOf(pass: any, fail: any): string[] {
  const res: Resources = pass?.Resources ?? {};
  const lam = Object.keys(res).filter((k) => LAMBDA_TYPES.includes(res[k]?.Type)).sort();
  const diff = lam.filter((k) => JSON.stringify(res[k]) !== JSON.stringify(fail?.Resources?.[k]));
  return diff.length ? diff : lam;
}

export function withProps(template: any, id: string, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const sub = (s: string) => ({ 'Fn::Sub': s });
const set = (base: Props, k: string, v: unknown, kind = `value-${k}`): [string, Props] => { const c = clone(base); c[k] = clone(v); return [kind, c]; };

function* gOmission(base: Props): Gen {
  for (const k of Object.keys(base)) { const c = clone(base); delete c[k]; yield ['omission', c]; }
  for (const [k, v] of Object.entries(base)) {
    if (!isObj(v) || Object.keys(v).length < 2) continue;
    for (const kk of Object.keys(v)) { const c = clone(base); delete c[k][kk]; yield ['omission', c]; }
  }
}

const RUNTIMES = ['python3.12', 'python3.13', 'python3.14', 'python3.9', 'python2.7', 'python3.99', 'nodejs22.x', 'nodejs24.x', 'nodejs12.x', 'Python3.12', ''];
const env = (o: Record<string, string>) => ({ Variables: o });

function* gFunction(base: Props): Gen {
  for (const v of [0, 1, 3, 900, 901, 1800, 1801, '30']) yield set(base, 'Timeout', v);
  for (const v of [127, 128, 129, 3008, 10240, 10241, '256']) yield set(base, 'MemorySize', v);
  for (const v of [511, 512, 10240, 10241]) yield set(base, 'EphemeralStorage', { Size: v });
  for (const v of RUNTIMES) yield set(base, 'Runtime', v);
  for (const v of ['index.handler', 'handler', 'index.', 'a/b.handler', `index.${'h'.repeat(122)}`, `index.${'h'.repeat(123)}`, 'index handler', '']) yield set(base, 'Handler', v);
  for (const v of [
    env({ A1: 'v' }), env({ '1A': 'v' }), env({ _A: 'v' }), env({ A: 'v' }), env({ 'A-B': 'v' }), env({ AWS_REGION: 'x' }), env({ AWS_LAMBDA_EXEC_WRAPPER: '/x' }),
    env({ A: 'x'.repeat(4090) }), env({ A: 'x'.repeat(4100) }), env({}), {},
  ]) yield set(base, 'Environment', v);
  for (const v of ['Active', 'PassThrough', 'active', 'Foo']) yield set(base, 'TracingConfig', { Mode: v });
  for (const v of [
    { LogFormat: 'JSON' }, { LogFormat: 'Text' }, { LogFormat: 'json' }, { LogFormat: 'Text', ApplicationLogLevel: 'INFO' }, { LogFormat: 'Text', SystemLogLevel: 'INFO' },
    { LogFormat: 'JSON', ApplicationLogLevel: 'TRACE', SystemLogLevel: 'DEBUG' }, { LogFormat: 'JSON', SystemLogLevel: 'TRACE' }, { LogFormat: 'JSON', ApplicationLogLevel: 'VERBOSE' },
    { LogFormat: 'JSON', SystemLogLevel: 'info' }, { ApplicationLogLevel: 'INFO' },
    { LogGroup: '/aws/lambda/cdkpf' }, { LogGroup: 'cdkpf' }, { LogGroup: 'aws/cdkpf' }, { LogGroup: 'aws:cdkpf' }, { LogGroup: 'a b' }, { LogGroup: 'a:b' }, { LogGroup: 'a'.repeat(512) }, { LogGroup: 'a'.repeat(513) }, { LogGroup: '' },
  ]) yield set(base, 'LoggingConfig', v);
  for (const v of [['x86_64'], ['arm64'], ['x86_64', 'arm64'], [], ['ARM64']]) yield set(base, 'Architectures', v);
  for (const v of ['Allow', 'Terminate', 'allow', 'X']) yield set(base, 'RecursiveLoop', v);
  for (const v of ['PublishedVersions', 'None', 'X']) yield set(base, 'SnapStart', { ApplyOn: v });
  for (const v of [0, 1, 899, 900, 901, -1]) yield set(base, 'ReservedConcurrentExecutions', v);
  for (const v of ['', 'a'.repeat(256), 'a'.repeat(257)]) yield set(base, 'Description', v);
  for (const v of ['cdkpf-fn', 'a'.repeat(64), 'a'.repeat(65), 'a b', 'a:b', 'a.b']) yield set(base, 'FunctionName', v);
  for (const v of ['Zip', 'Image', 'zip']) yield set(base, 'PackageType', v);
  for (const v of [{ UpdateRuntimeOn: 'Auto' }, { UpdateRuntimeOn: 'FunctionUpdate' }, { UpdateRuntimeOn: 'Manual' }, { UpdateRuntimeOn: 'X' }]) yield set(base, 'RuntimeManagementConfig', v);
  for (const v of ['PER_TENANT', 'X']) yield set(base, 'TenancyConfig', { TenantIsolationMode: v });
  for (const v of [
    { S3Bucket: sub('cdkpf-fixtures-${AWS::AccountId}'), S3Key: 'cdkpf-code.zip' },
    { S3Bucket: sub('cdkpf-fixtures-${AWS::AccountId}') },
    { S3Key: 'cdkpf-code.zip' },
    { S3Bucket: sub('cdkpf-fixtures-${AWS::AccountId}'), S3Key: 'cdkpf-missing.zip' },
    { ZipFile: 'def handler(e, c):\n    return 0\n', S3Bucket: sub('cdkpf-fixtures-${AWS::AccountId}'), S3Key: 'cdkpf-code.zip' },
    { ImageUri: sub('${AWS::AccountId}.dkr.ecr.${AWS::Region}.amazonaws.com/repo:latest') },
  ]) yield set(base, 'Code', v, 'code-shape');
  for (const v of [
    [sub('arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:layer:cdkpf-missing:1')],
    [sub('arn:${AWS::Partition}:lambda:eu-west-1:${AWS::AccountId}:layer:cdkpf-missing:1')],
    [],
  ]) yield set(base, 'Layers', v);
}

function* gVersion(base: Props): Gen {
  for (const v of [0, 1, 2, -1]) yield set(base, 'ProvisionedConcurrencyConfig', { ProvisionedConcurrentExecutions: v });
  for (const v of ['', 'a'.repeat(256), 'a'.repeat(257)]) yield set(base, 'Description', v);
  for (const v of [{ UpdateRuntimeOn: 'Auto' }, { UpdateRuntimeOn: 'FunctionUpdate' }, { UpdateRuntimeOn: 'Manual' }, { UpdateRuntimeOn: 'X' }]) yield set(base, 'RuntimePolicy', v);
  for (const v of ['', 'x', 'a'.repeat(64)]) yield set(base, 'CodeSha256', v);
}

function* gAlias(base: Props): Gen {
  for (const v of ['live', '1', 'a-b_c', '$LATEST', 'LATEST', 'a'.repeat(128), 'a'.repeat(129), '', 'a b']) yield set(base, 'Name', v);
  for (const v of ['$LATEST', '1', '2', '0', 'live', '']) yield set(base, 'FunctionVersion', v);
  for (const v of ['', 'a'.repeat(256), 'a'.repeat(257)]) yield set(base, 'Description', v);
  const w = (l: [string, unknown][]) => ({ AdditionalVersionWeights: l.map(([FunctionVersion, FunctionWeight]) => ({ FunctionVersion, FunctionWeight })) });
  for (const v of [
    w([['1', 0.5]]), w([['1', 0]]), w([['1', 1]]), w([['1', 1.5]]), w([['1', -0.1]]), w([['$LATEST', 0.5]]), w([['2', 0.5]]),
    w([['1', 0.5], ['1', 0.2]]), w([['1', 0.5], ['2', 0.2]]), w([]), {},
  ]) yield set(base, 'RoutingConfig', v);
  for (const v of [0, 1, -1]) yield set(base, 'ProvisionedConcurrencyConfig', { ProvisionedConcurrentExecutions: v });
}

const SVC = ['s3.amazonaws.com', 'sns.amazonaws.com', 'events.amazonaws.com', 'S3.amazonaws.com', 's3 .amazonaws.com', 's3', 's3.amazonaws', 'lambda.amazonaws.com', '*', '123456789012',
  sub('${AWS::AccountId}'), sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:root'), 'arn:aws:iam::111122223333:root', ''];

function* gPermission(base: Props): Gen {
  for (const v of SVC) yield set(base, 'Principal', v);
  for (const v of ['lambda:InvokeFunction', 'lambda:InvokeFunctionUrl', 'lambda:GetFunction', 'lambda:*', 'InvokeFunction', 'lambda:invokefunction', 's3:GetObject', '']) yield set(base, 'Action', v);
  const fnRef = base.FunctionName;
  for (const v of [
    { 'Fn::GetAtt': [isObj(fnRef) && typeof fnRef.Ref === 'string' ? fnRef.Ref : 'F', 'Arn'] },
    { 'Fn::Join': [':', [fnRef, '$LATEST']] }, { 'Fn::Join': [':', [fnRef, 'live']] }, { 'Fn::Join': [':', [fnRef, '1']] },
    sub('arn:${AWS::Partition}:lambda:eu-west-1:${AWS::AccountId}:function:cdkpf-x'), 'cdkpf-missing', 'a'.repeat(141),
  ]) yield set(base, 'FunctionName', v);
  for (const v of [sub('arn:${AWS::Partition}:s3:::cdkpf-b'), 'arn:aws:s3:::cdkpf-b', 'not-an-arn', '']) yield set(base, 'SourceArn', v);
  for (const v of [sub('${AWS::AccountId}'), '111122223333', '1234', 'abc']) yield set(base, 'SourceAccount', v);
  for (const v of ['NONE', 'AWS_IAM', 'none', 'X']) yield set(base, 'FunctionUrlAuthType', v);
  for (const v of ['o-abcdefghij', 'o-a', 'x']) yield set(base, 'PrincipalOrgID', v);
  for (const v of [true, false]) yield set(base, 'InvokedViaFunctionUrl', v);
  for (const v of ['tok', 'a'.repeat(256), 'a'.repeat(257)]) yield set(base, 'EventSourceToken', v);
}

function* gEic(base: Props): Gen {
  for (const v of [-1, 0, 1, 2, 3]) yield set(base, 'MaximumRetryAttempts', v);
  for (const v of [59, 60, 21600, 21601]) yield set(base, 'MaximumEventAgeInSeconds', v);
  for (const v of ['$LATEST', '1', 'live', 'x', '']) yield set(base, 'Qualifier', v);
  const d = (k: string, x: unknown) => ({ [k]: { Destination: x } });
  for (const k of ['OnSuccess', 'OnFailure']) {
    for (const x of [
      sub('arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:cdkpf-missing'),
      sub('arn:${AWS::Partition}:sqs:eu-west-1:${AWS::AccountId}:cdkpf-missing'),
      sub('arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:cdkpf-missing'),
      sub('arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:cdkpf-missing'),
      sub('arn:${AWS::Partition}:events:${AWS::Region}:${AWS::AccountId}:event-bus/default'),
      'arn:aws:s3:::cdkpf-b', sub('arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/t'), 'not-an-arn',
    ]) yield set(base, 'DestinationConfig', d(k, x), 'destination');
  }
  yield set(base, 'DestinationConfig', {}, 'destination');
}

function* gLayer(base: Props): Gen {
  for (const v of [[], ['python3.12'], ['nodejs99.x'], ['python2.7'], ['java8'], ['Python3.12'], Array.from({ length: 15 }, (_, i) => RUNTIMES[i % 3]),
    ['python3.12', 'python3.13', 'python3.14', 'python3.11', 'python3.10', 'python3.9', 'nodejs18.x', 'nodejs20.x', 'nodejs22.x', 'java11', 'java17', 'java21', 'dotnet8', 'ruby3.3', 'provided.al2023'],
    ['python3.12', 'python3.13', 'python3.14', 'python3.11', 'python3.10', 'python3.9', 'nodejs18.x', 'nodejs20.x', 'nodejs22.x', 'java11', 'java17', 'java21', 'dotnet8', 'ruby3.3', 'provided.al2023', 'provided.al2'],
  ]) yield set(base, 'CompatibleRuntimes', v);
  for (const v of [[], ['x86_64'], ['arm64'], ['x86_64', 'arm64'], ['ARM64'], ['x86_64', 'arm64', 'x86_64']]) yield set(base, 'CompatibleArchitectures', v);
  for (const v of ['cdkpf-l', 'a'.repeat(140), 'a'.repeat(141), '1a', 'a b', 'a:b', 'a.b', sub('arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:layer:cdkpf-l'), '']) yield set(base, 'LayerName', v);
  for (const v of ['', 'a'.repeat(256), 'a'.repeat(257)]) yield set(base, 'Description', v);
  for (const v of ['MIT', 'a'.repeat(512), 'a'.repeat(513)]) yield set(base, 'LicenseInfo', v);
  const content = isObj(base.Content) ? base.Content : {};
  for (const v of ['COPY', 'REFERENCE', 'copy', 'X']) yield set(base, 'Content', { ...content, S3ObjectStorageMode: v }, 'value-S3ObjectStorageMode');
  for (const v of [{ S3Key: 'l.zip' }, { S3Bucket: content.S3Bucket }, { ...content, S3Key: 'cdkpf-missing.zip' }, { ...content, S3ObjectVersion: 'null' }]) yield set(base, 'Content', v, 'content-shape');
}

function* gLayerPermission(base: Props): Gen {
  for (const v of ['lambda:GetLayerVersion', 'lambda:*', 'lambda:ListLayerVersions', 'GetLayerVersion', '']) yield set(base, 'Action', v);
  for (const v of ['*', '111122223333', sub('${AWS::AccountId}'), 'arn:aws:iam::111122223333:root', 'x', '']) yield set(base, 'Principal', v);
  for (const v of ['o-abcdefghij', 'o-a', 'x']) {
    yield set(base, 'OrganizationId', v);
    yield ['organization', { ...clone(base), OrganizationId: v, Principal: '111122223333' }];
  }
}

function* gUrl(base: Props): Gen {
  for (const v of ['NONE', 'AWS_IAM', 'none', 'X', '']) yield set(base, 'AuthType', v);
  for (const v of ['BUFFERED', 'RESPONSE_STREAM', 'buffered', 'X']) yield set(base, 'InvokeMode', v);
  for (const v of ['$LATEST', 'live', '1', 'x', '']) yield set(base, 'Qualifier', v);
  const c = (o: Props) => ({ ...(isObj(base.Cors) ? base.Cors : {}), ...o });
  for (const v of [
    c({ AllowOrigins: ['*'] }), c({ AllowOrigins: ['*', 'https://example.com'] }), c({ AllowOrigins: ['https://example.com'] }), c({ AllowOrigins: [] }), c({ AllowOrigins: ['a'.repeat(253)] }),
    c({ AllowMethods: ['*'] }), c({ AllowMethods: ['GET', '*'] }), c({ AllowMethods: ['GET'] }), c({ AllowMethods: ['get'] }), c({ AllowMethods: ['FOO'] }), c({ AllowMethods: ['GET', 'GET'] }),
    c({ MaxAge: -1 }), c({ MaxAge: 0 }), c({ MaxAge: 86400 }), c({ MaxAge: 86401 }),
    c({ AllowCredentials: true, AllowOrigins: ['*'] }), c({ AllowHeaders: ['x-a'] }), c({ AllowHeaders: ['a b'] }), c({ ExposeHeaders: ['x-a'] }), {},
  ]) yield set(base, 'Cors', v);
  const fn = base.TargetFunctionArn;
  const fid = isObj(fn) && Array.isArray(fn['Fn::GetAtt']) ? fn['Fn::GetAtt'][0] : 'F';
  for (const v of [{ Ref: fid }, { 'Fn::Join': [':', [{ 'Fn::GetAtt': [fid, 'Arn'] }, 'live']] }, 'a'.repeat(141), 'cdkpf-missing']) yield set(base, 'TargetFunctionArn', v);
}

function* gEsm(base: Props): Gen {
  for (const v of [0, 1, 10, 11, 100, 1000, 10000, 10001]) yield set(base, 'BatchSize', v);
  for (const v of [0, 1, 300, 301]) yield set(base, 'MaximumBatchingWindowInSeconds', v);
  for (const v of ['LATEST', 'TRIM_HORIZON', 'AT_TIMESTAMP', 'latest']) yield set(base, 'StartingPosition', v);
  yield ['value-StartingPositionTimestamp', { ...clone(base), StartingPosition: 'AT_TIMESTAMP', StartingPositionTimestamp: 1767225600 }];
  for (const v of [['ReportBatchItemFailures'], ['X'], []]) yield set(base, 'FunctionResponseTypes', v);
  const f = (...p: string[]) => ({ Filters: p.map((Pattern) => ({ Pattern })) });
  for (const v of [f('{"body":{"a":["b"]}}'), f('{"body":{"a":"b"}}'), f('{"body":{"a":[{"prefix":"b"}]}}'), f('not json'), f(), f(...Array.from({ length: 5 }, (_, i) => `{"body":{"a":["${i}"]}}`)),
    f(...Array.from({ length: 10 }, (_, i) => `{"body":{"a":["${i}"]}}`)), f(...Array.from({ length: 11 }, (_, i) => `{"body":{"a":["${i}"]}}`))]) yield set(base, 'FilterCriteria', v);
  for (const v of [1, 2, 1000, 1001]) yield set(base, 'ScalingConfig', { MaximumConcurrency: v });
  for (const v of [-1, 0, 10000, 10001]) yield set(base, 'MaximumRetryAttempts', v);
  for (const v of [-1, 59, 60, 604800, 604801]) yield set(base, 'MaximumRecordAgeInSeconds', v);
  for (const v of [0, 1, 10, 11]) yield set(base, 'ParallelizationFactor', v);
  for (const v of [0, 900, 901]) yield set(base, 'TumblingWindowInSeconds', v);
  for (const v of [true, false]) yield set(base, 'BisectBatchOnFunctionError', v);
  for (const v of [true, false]) yield set(base, 'Enabled', v);
  for (const v of [['EventCount'], ['ErrorCount'], ['KafkaMetrics'], ['X'], []]) yield set(base, 'MetricsConfig', { Metrics: v });
  for (const v of ['DEBUG', 'INFO', 'WARN', 'X']) yield set(base, 'LoggingConfig', { SystemLogLevel: v });
  for (const v of [{ MinimumPollers: 1, MaximumPollers: 2 }, { MinimumPollers: 0 }, { MinimumPollers: 2, MaximumPollers: 1 }, { MaximumPollers: 2001 }, { PollerGroupName: 'g' }]) {
    yield set(base, 'ProvisionedPollerConfig', v);
  }
  for (const x of [
    sub('arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:cdkpf-missing'), sub('arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:cdkpf-missing'),
    'arn:aws:s3:::cdkpf-b', sub('arn:${AWS::Partition}:sqs:eu-west-1:${AWS::AccountId}:cdkpf-missing'),
  ]) yield set(base, 'DestinationConfig', { OnFailure: { Destination: x } }, 'destination');
  for (const v of [
    sub('arn:${AWS::Partition}:sqs:eu-west-1:${AWS::AccountId}:cdkpf-missing'), sub('arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:cdkpf-missing'),
    sub('arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:cdkpf-missing'), 'not-an-arn',
  ]) yield set(base, 'EventSourceArn', v);
  for (const v of ['a'.repeat(140), 'a'.repeat(141), 'cdkpf-missing', sub('arn:${AWS::Partition}:lambda:eu-west-1:${AWS::AccountId}:function:cdkpf-x')]) yield set(base, 'FunctionName', v);
}

const GENS: Record<string, (b: Props) => Gen> = {
  [FN]: gFunction, [VER]: gVersion, [ALIAS]: gAlias, [PERM]: gPermission, [EIC]: gEic, [LAYER]: gLayer, [LPERM]: gLayerPermission, [URL_T]: gUrl, [ESM]: gEsm,
};

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-lambda-';

export const lambdaFunction: ApiFamily = {
  name: 'lambda-function',
  resourceTypes: TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  translationLoss: {
    [`${P}alias-additional-version-distinct`]: 'RoutingConfig.AdditionalVersionWeights is a list in CloudFormation and a {version: weight} map in CreateAlias: two entries for one version collapse into one key',
  },
  notApplicable: {
    [`${P}cfnresponse-import`]: 'the failure shows only when the function runs (a probe custom resource invokes it); CreateFunction accepts the code',
    [`${P}zipfile-handler-module`]: 'the failure shows only when the function runs (Runtime.ImportModuleError behind a probe); CreateFunction accepts the code',
    [`${P}zipfile-handler-missing`]: 'the failure shows only when the function runs (behind a probe); CreateFunction accepts the code',
    [`${P}url-none-invoke-function-permission`]: 'the failure shows only when the URL is invoked (403 behind a probe); every call is accepted',
    [`${P}layerperm-arn-version-suffix`]: 'AddLayerVersionPermission takes LayerName and VersionNumber apart; a LayerVersionArn without the version number cannot be written as its input',
    [`${P}reserved-concurrency-zero`]: 'the failure shows only when the function is invoked (throttled behind a probe); PutFunctionConcurrency 0 is accepted',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical,
  call,
  *mutants(_ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const id of targetsOf(pass, fail)) {
      const r = pass.Resources[id];
      const base = r.Properties ?? {};
      for (const [kind, c] of gOmission(base)) yield [kind, withProps(pass, id, c)];
      for (const [kind, c] of GENS[r.Type](base)) yield [kind, withProps(pass, id, c)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    const res: Resources = template.Resources ?? {};
    for (const [id, r] of Object.entries<any>(res)) {
      if (!LAMBDA_TYPES.includes(r.Type)) continue;
      const props = r.Properties ?? {};
      for (const k of Object.keys(props)) { const n = clone(props); delete n[k]; yield [`remove ${id}.${k}`, withProps(template, id, n)]; }
      for (const [k, v] of Object.entries<any>(props)) {
        if (!isObj(v)) continue;
        for (const kk of Object.keys(v)) { const n = clone(props); delete n[k][kk]; yield [`remove ${id}.${k}.${kk}`, withProps(template, id, n)]; }
      }
    }
    // ほかの論理 ID から参照されていないリソースを外す
    for (const id of Object.keys(res)) {
      const others = { ...res }; delete others[id];
      if (JSON.stringify(others).includes(`"${id}"`) || JSON.stringify(others).includes(`\${${id}`)) continue;
      const t = clone(template); delete t.Resources[id];
      if (Object.keys(t.Resources).length) yield [`remove resource ${id}`, t];
    }
  },
  focus: (template) => toApiInput(template).filter((s) => LAMBDA_TYPES.includes(template.Resources[s.id].Type)),
};
