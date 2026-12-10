/**
 * emulator-sweep の Amazon Data Firehose ファミリー（AWS::KinesisFirehose::DeliveryStream -> CreateDeliveryStream）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートが定義する前提のリソースを API で先に作り、そのあと配信ストリームを
 * 論理 ID 順に CreateDeliveryStream で作る:
 *   AWS::KMS::Key             -> CreateKey（KeyPolicy / Description / KeySpec / KeyUsage。エミュレータは KMS キーを 500 個までしか
 *                                持たないので、同じ入力のキーは接続ごとに 1 度だけ作って使い回し、消さない: sfn-statemachine と同じ）
 *   AWS::S3::Bucket           -> CreateBucket（名前は `cdkpf-<論理 ID>-<乱数>`。書いてあれば英数字だけ乱数に替える）
 *   AWS::IAM::Role            -> CreateRole + Policies を PutRolePolicy（エミュレータは本物と同じくロールの権限を見る:
 *                                Kinesis ソースなら kinesis:DescribeStream、Iceberg なら glue:GetTable。実測 1.0.1111）
 *   AWS::IAM::Policy          -> Roles の各ロールに PutRolePolicy
 *   AWS::Logs::LogGroup / LogStream -> CreateLogGroup / CreateLogStream
 *   AWS::Kinesis::Stream      -> CreateStream（ACTIVE を待つ）
 *   AWS::Glue::Database / Table -> CreateDatabase / CreateTable（名前はテンプレートのまま。ポリシーが名前で指すため。最後に消す）
 *   AWS::SecretsManager::Secret -> CreateSecret（GenerateSecretString は乱数の文字列にする）
 *   AWS::Lambda::Function     -> CreateFunction（インラインの ZipFile だけ）
 *   AWS::KinesisFirehose::DeliveryStream -> CreateDeliveryStream。CREATING の間待ち、CREATING_FAILED は拒否として数える
 *                                （FailureDescription の Type をコードに）。DescribeDeliveryStream / ListTagsForDeliveryStream で往復を
 *                                確かめ、最後に AllowForceDelete で消す。
 * OpenSearch ドメインなど、ここに無いリソースタイプは MapperError（作らずに送ると、送り先が無いことをエミュレータが判定してしまう）。
 *
 * 配信ストリームのプロパティは SDK のモデル（@aws-sdk/client-firehose の CreateDeliveryStreamInput$ スキーマ）をたどって写す。
 * CloudFormation とサービスで名前が同じ項目はそのまま、違うのは RENAMES の 2 つだけ（CatalogArn -> CatalogARN、
 * Iceberg の s3BackupMode -> S3BackupMode。スキーマ同士の機械比較で確かめた）。モデルに無い項目（DatabaseSourceConfiguration の
 * Digest / PublicCertificate など）は MapperError。数値と真偽値は CloudFormation と同じく文字列でも受け、API の型に直す。
 *
 * 参照: Ref / Fn::GetAtt Arn / Fn::Sub（${Logical} / ${Logical.Arn} / 擬似パラメータ）/ Fn::Join / Fn::Select / Fn::Split は
 * トークンにして、作ったものの値に置き換える。アカウントはエミュレータのもの（000000000000）。テンプレートは自分のアカウントを
 * 123456789012 と書く（エンジンの評価と同じ）ので、ARN 中の `:123456789012:` もエミュレータのアカウントに読み替える
 * （「ローカル化」。API 入力の重複排除・JSONL にはテンプレートの値のまま残す）。ローカル化した ARN がテンプレートに無い
 * IAM ロール・Kinesis ストリーム・S3 バケットを指していれば、アカウントにあるものとして接続ごとに 1 度だけ作る
 * （ロールは firehose が引き受けられて何でも許す。存在と権限はこのファミリーでは測らない）。別のアカウントの ARN
 * （999988887777 など）はそのまま送ってエミュレータに判定させる。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as firehoseSdk from '@aws-sdk/client-firehose';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateDeliveryStreamCommand, DeleteDeliveryStreamCommand, DescribeDeliveryStreamCommand, FirehoseClient, ListTagsForDeliveryStreamCommand,
} from '@aws-sdk/client-firehose';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as glueSdk from '@aws-sdk/client-glue';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateDatabaseCommand, CreateTableCommand, DeleteDatabaseCommand, GlueClient } from '@aws-sdk/client-glue';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, IAMClient, PutRolePolicyCommand } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateStreamCommand, DeleteStreamCommand, DescribeStreamSummaryCommand, KinesisClient } from '@aws-sdk/client-kinesis';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateKeyCommand, KMSClient } from '@aws-sdk/client-kms';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateFunctionCommand, DeleteFunctionCommand, LambdaClient } from '@aws-sdk/client-lambda';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CloudWatchLogsClient, CreateLogGroupCommand, CreateLogStreamCommand, DeleteLogGroupCommand } from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateBucketCommand, DeleteBucketCommand, S3Client } from '@aws-sdk/client-s3';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateSecretCommand, DeleteSecretCommand, SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
// Kinesis の既定は HTTP/2 のハンドラで、エミュレータは ALPN で h2 を返さない（logs / kinesis-stream ファミリーと同じ）。
// eslint-disable-next-line import/no-extraneous-dependencies
import { NodeHttpHandler } from '@smithy/node-http-handler';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- constants

export const DS = 'AWS::KinesisFirehose::DeliveryStream';
const BUCKET = 'AWS::S3::Bucket';
const ROLE = 'AWS::IAM::Role';
const POLICY = 'AWS::IAM::Policy';
const LOG_GROUP = 'AWS::Logs::LogGroup';
const LOG_STREAM = 'AWS::Logs::LogStream';
const STREAM = 'AWS::Kinesis::Stream';
const KEY = 'AWS::KMS::Key';
const GLUE_DB = 'AWS::Glue::Database';
const GLUE_TABLE = 'AWS::Glue::Table';
const SECRET = 'AWS::SecretsManager::Secret';
const FUNCTION = 'AWS::Lambda::Function';
const REGION = 'us-east-1';
/** テンプレートが自分のアカウントとして書く ID（エンジンの評価と同じ）。 */
export const TEMPLATE_ACCOUNT = '123456789012';
/** CloudFormation の AWS::StackId の代わり（決定的にして、変異体の重複排除を効かせる）。 */
const STACK_UUID = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';

export const ACCOUNT_TOKEN = '${cdkpf:account}';
export const refToken = (id: string) => `\${cdkpf:ref:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(ref|arn):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

// ---------------------------------------------------------------- intrinsics

/** Ref / Fn::GetAtt Arn で値を持つリソースタイプ。 */
const REF_TYPES = new Set([BUCKET, ROLE, LOG_GROUP, LOG_STREAM, STREAM, KEY, GLUE_DB, GLUE_TABLE, SECRET, FUNCTION]);
const ARN_TYPES = new Set([BUCKET, ROLE, LOG_GROUP, STREAM, KEY, SECRET, FUNCTION]);

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': ACCOUNT_TOKEN,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
  'AWS::StackId': `arn:aws:cloudformation:${REGION}:${ACCOUNT_TOKEN}:stack/cdkpf/${STACK_UUID}`,
};

/** 値の中の組み込み関数を解決する（擬似パラメータと、テンプレートの前提リソースへの参照）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const typeOf = (id: unknown) => (typeof id === 'string' ? resources[id]?.Type : undefined);
  const str = (x: unknown, w: string): string => {
    const r = resolveValue(x, resources, w);
    if (typeof r !== 'string') throw new MapperError(`${w}: not a string: ${JSON.stringify(x)}`);
    return r;
  };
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
  if (keys.length === 1 && keys[0] === 'Fn::Select') {
    const s = v['Fn::Select'];
    if (!Array.isArray(s) || s.length !== 2) throw new MapperError(`${where}: malformed Fn::Select`);
    const i = Number(resolveValue(s[0], resources, `${where}.Fn::Select[0]`));
    const list = resolveValue(s[1], resources, `${where}.Fn::Select[1]`);
    if (!Array.isArray(list) || !Number.isInteger(i) || i < 0 || i >= list.length) throw new MapperError(`${where}: Fn::Select out of range`);
    return list[i];
  }
  if (keys.length === 1 && keys[0] === 'Fn::Split') {
    const s = v['Fn::Split'];
    if (!Array.isArray(s) || s.length !== 2 || typeof s[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Split`);
    return str(s[1], `${where}.Fn::Split[1]`).split(s[0]);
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
 * CloudFormation とサービスで名前が違う項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。
 * CloudFormation のレジストリスキーマと SDK のモデルを機械的に突き合わせて見つけた 2 つだけ（2026-12-10、client-firehose 3.1188.0）。
 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  CatalogConfiguration: { CatalogArn: 'CatalogARN' },
  IcebergDestinationConfiguration: { s3BackupMode: 'S3BackupMode' },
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

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      // 64 | <要素の型>: 単純型のリスト
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) {
      if (!isObj(v)) throw new MapperError(`${where}: not a map`);
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s & ~128, `${where}.${k}`)]));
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
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && s[0] === 3) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const renames = RENAMES[s[2]] ?? {};
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const api = renames[k] ?? k;
      const i = names.indexOf(api);
      if (i < 0 || (renames[k] === undefined && Object.values(renames).includes(k))) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      if (api in out) throw new MapperError(`${where}: ${k} given twice`);
      out[api] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) {
    if (!isObj(v)) throw new MapperError(`${where}: not a map`);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s[5], `${where}.${k}`)]));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const CREATE_SCHEMA = (firehoseSdk as any)['CreateDeliveryStreamInput$'];
const TABLE_INPUT_SCHEMA = (glueSdk as any)['TableInput$'];
const DATABASE_INPUT_SCHEMA = (glueSdk as any)['DatabaseInput$'];

// ---------------------------------------------------------------- mapper

export interface MappedStream {
  /** テンプレートが書いた名前（無ければ call が付ける）。 */
  readonly DeliveryStreamName?: string;
  /** CreateDeliveryStream の DeliveryStreamName 以外の入力。 */
  readonly input: Record<string, unknown>;
}

export function mapDeliveryStream(props: unknown, resources: Record<string, any> = {}, where = 'Properties'): MappedStream {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${where}: not an object`);
  const { DeliveryStreamName, ...rest } = p;
  if ('DeliveryStreamName' in rest) throw new MapperError(`${where}: DeliveryStreamName`);
  const resolved = resolveValue(rest, resources, where);
  const input = toShape(resolved, CREATE_SCHEMA, where) as Record<string, unknown>;
  return {
    ...(DeliveryStreamName === undefined ? {} : { DeliveryStreamName: literal(DeliveryStreamName, resources, `${where}.DeliveryStreamName`) }),
    input,
  };
}

/** 前提リソース 1 つ分の作り方（call が順に作る）。 */
export type Prereq =
  | { readonly kind: 'key'; readonly input: Record<string, unknown> }
  | { readonly kind: 'bucket'; readonly name?: string }
  | { readonly kind: 'role'; readonly name?: string; readonly assume: string; readonly description?: string; readonly policies: { name: string; document: string }[] }
  | { readonly kind: 'policy'; readonly name: string; readonly document: string; readonly roles: string[] }
  | { readonly kind: 'logGroup'; readonly name?: string }
  | { readonly kind: 'logStream'; readonly group: string; readonly name?: string }
  | { readonly kind: 'stream'; readonly name?: string; readonly input: Record<string, unknown> }
  | { readonly kind: 'glueDatabase'; readonly catalogId?: string; readonly input: Record<string, unknown> }
  | { readonly kind: 'glueTable'; readonly catalogId?: string; readonly database: string; readonly input: Record<string, unknown> }
  | { readonly kind: 'secret'; readonly name?: string; readonly value: string }
  | { readonly kind: 'function'; readonly name?: string; readonly role: string; readonly runtime: string; readonly handler: string; readonly code: string; readonly timeout?: number };

/**
 * 作る順（参照される側が先）。ロールは先に作り、権限（ロールの Policies と AWS::IAM::Policy）は最後に付ける
 * （ポリシーはあとで作るシークレットやストリームを ARN で指すため。配信ストリームを作る時点では全部そろっている）。
 */
const ORDER: Record<Prereq['kind'], number> = {
  key: 0, bucket: 1, role: 2, logGroup: 3, logStream: 4, stream: 5, glueDatabase: 6, glueTable: 7, secret: 8, function: 9, policy: 10,
};

const doc = (v: unknown, resources: Record<string, any>, where: string): string => {
  if (typeof v === 'string') return v;
  if (isObj(v)) return JSON.stringify(resolveValue(v, resources, where));
  throw new MapperError(`${where}: not a policy document`);
};

function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

export function mapPrereq(type: string, props: unknown, resources: Record<string, any>, where: string): Prereq {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${where}: not an object`);
  const lit = (k: string) => literal(p[k], resources, `${where}.${k}`);
  const opt = (k: string) => (p[k] === undefined ? undefined : lit(k));
  switch (type) {
    case KEY: {
      only(p, ['Description', 'KeyPolicy', 'KeySpec', 'KeyUsage', 'Enabled', 'EnableKeyRotation'], where);
      const input: Record<string, unknown> = {};
      if (p.KeyPolicy !== undefined) input.Policy = doc(p.KeyPolicy, resources, `${where}.KeyPolicy`);
      if (p.Description !== undefined) input.Description = lit('Description');
      if (p.KeySpec !== undefined) input.KeySpec = lit('KeySpec');
      // CloudFormation は KeyUsage の既定 ENCRYPT_DECRYPT を送る（kms-key ファミリーと同じ）
      input.KeyUsage = p.KeyUsage === undefined ? 'ENCRYPT_DECRYPT' : lit('KeyUsage');
      // Enabled: false / EnableKeyRotation は配信ストリームの作成に効く形では写せない
      if (p.Enabled !== undefined && p.Enabled !== true && p.Enabled !== 'true') throw new MapperError(`${where}.Enabled: a disabled key is not mapped`);
      return { kind: 'key', input };
    }
    case BUCKET:
      only(p, ['BucketName'], where);
      return { kind: 'bucket', name: opt('BucketName') };
    case ROLE: {
      only(p, ['AssumeRolePolicyDocument', 'Description', 'Policies', 'RoleName'], where);
      if (p.AssumeRolePolicyDocument === undefined) throw new MapperError(`${where}: AssumeRolePolicyDocument is required`);
      const policies = (p.Policies ?? []) as unknown[];
      if (!Array.isArray(policies)) throw new MapperError(`${where}.Policies: not a list`);
      return {
        kind: 'role',
        name: opt('RoleName'),
        assume: doc(p.AssumeRolePolicyDocument, resources, `${where}.AssumeRolePolicyDocument`),
        ...(p.Description === undefined ? {} : { description: lit('Description') }),
        policies: policies.map((x, i) => {
          const w = `${where}.Policies[${i}]`;
          if (!isObj(x)) throw new MapperError(`${w}: not an object`);
          only(x, ['PolicyName', 'PolicyDocument'], w);
          return { name: literal(x.PolicyName, resources, `${w}.PolicyName`), document: doc(x.PolicyDocument, resources, `${w}.PolicyDocument`) };
        }),
      };
    }
    case POLICY: {
      only(p, ['PolicyName', 'PolicyDocument', 'Roles'], where);
      if (!Array.isArray(p.Roles) || !p.Roles.length) throw new MapperError(`${where}.Roles: only policies on roles are mapped`);
      return {
        kind: 'policy',
        name: lit('PolicyName'),
        document: doc(p.PolicyDocument, resources, `${where}.PolicyDocument`),
        roles: p.Roles.map((r: unknown, i: number) => literal(r, resources, `${where}.Roles[${i}]`)),
      };
    }
    case LOG_GROUP:
      only(p, ['LogGroupName'], where);
      return { kind: 'logGroup', name: opt('LogGroupName') };
    case LOG_STREAM:
      only(p, ['LogGroupName', 'LogStreamName'], where);
      return { kind: 'logStream', group: lit('LogGroupName'), name: opt('LogStreamName') };
    case STREAM: {
      only(p, ['Name', 'ShardCount', 'StreamModeDetails'], where);
      const input: Record<string, unknown> = {};
      if (p.ShardCount !== undefined) input.ShardCount = int(p.ShardCount, `${where}.ShardCount`);
      if (p.StreamModeDetails !== undefined) {
        if (!isObj(p.StreamModeDetails)) throw new MapperError(`${where}.StreamModeDetails: not an object`);
        only(p.StreamModeDetails, ['StreamMode'], `${where}.StreamModeDetails`);
        input.StreamModeDetails = { StreamMode: literal(p.StreamModeDetails.StreamMode, resources, `${where}.StreamModeDetails.StreamMode`) };
      } else {
        // CloudFormation の既定は PROVISIONED（kinesis-stream ファミリーで実測）
        input.StreamModeDetails = { StreamMode: 'PROVISIONED' };
        if (input.ShardCount === undefined) input.ShardCount = 1;
      }
      return { kind: 'stream', name: opt('Name'), input };
    }
    case GLUE_DB:
      only(p, ['CatalogId', 'DatabaseInput'], where);
      return {
        kind: 'glueDatabase',
        catalogId: opt('CatalogId'),
        input: toShape(resolveValue(p.DatabaseInput, resources, `${where}.DatabaseInput`), DATABASE_INPUT_SCHEMA, `${where}.DatabaseInput`) as Record<string, unknown>,
      };
    case GLUE_TABLE:
      only(p, ['CatalogId', 'DatabaseName', 'TableInput'], where);
      return {
        kind: 'glueTable',
        catalogId: opt('CatalogId'),
        database: lit('DatabaseName'),
        input: toShape(resolveValue(p.TableInput, resources, `${where}.TableInput`), TABLE_INPUT_SCHEMA, `${where}.TableInput`) as Record<string, unknown>,
      };
    case SECRET: {
      only(p, ['Name', 'SecretString', 'GenerateSecretString', 'Description'], where);
      if (p.SecretString !== undefined && p.GenerateSecretString !== undefined) throw new MapperError(`${where}: SecretString and GenerateSecretString`);
      let value = 'cdkpf-secret-value';
      if (p.SecretString !== undefined) value = lit('SecretString');
      if (p.GenerateSecretString !== undefined) {
        const g = p.GenerateSecretString;
        if (!isObj(g)) throw new MapperError(`${where}.GenerateSecretString: not an object`);
        only(g, ['SecretStringTemplate', 'GenerateStringKey', 'ExcludePunctuation', 'ExcludeCharacters', 'PasswordLength'], `${where}.GenerateSecretString`);
        if ((g.SecretStringTemplate === undefined) !== (g.GenerateStringKey === undefined)) {
          throw new MapperError(`${where}.GenerateSecretString: SecretStringTemplate and GenerateStringKey go together`);
        }
        // 乱数の代わりに決定的な値（送る値そのものは配信ストリームの判定に効かない）
        value = g.SecretStringTemplate === undefined ? 'cdkpfGeneratedPassword1'
          : JSON.stringify({ ...JSON.parse(literal(g.SecretStringTemplate, resources, `${where}.GenerateSecretString.SecretStringTemplate`)), [literal(g.GenerateStringKey, resources, `${where}.GenerateSecretString.GenerateStringKey`)]: 'cdkpfGeneratedPassword1' });
      }
      return { kind: 'secret', name: opt('Name'), value };
    }
    case FUNCTION: {
      only(p, ['Code', 'FunctionName', 'Handler', 'Role', 'Runtime', 'Timeout'], where);
      if (!isObj(p.Code) || typeof p.Code.ZipFile !== 'string') throw new MapperError(`${where}.Code: only an inline ZipFile is mapped`);
      only(p.Code, ['ZipFile'], `${where}.Code`);
      return {
        kind: 'function',
        name: opt('FunctionName'),
        role: lit('Role'),
        runtime: lit('Runtime'),
        handler: lit('Handler'),
        code: p.Code.ZipFile,
        ...(p.Timeout === undefined ? {} : { timeout: int(p.Timeout, `${where}.Timeout`) }),
      };
    }
    default:
      throw new MapperError(`resource ${where} (${type}) is not a delivery stream or a prerequisite this family creates`);
  }
}

export interface FirehosePlan {
  readonly prereqs: Readonly<Record<string, Prereq>>;
  readonly streams: Readonly<Record<string, MappedStream>>;
}

const tokensIn = (s: string): string[] => [...s.matchAll(TOKEN_RE)].map((m) => m[2]);

export function plan(template: any): FirehosePlan {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const prereqs: Record<string, Prereq> = {};
  const streams: Record<string, MappedStream> = {};
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, ['Type', 'Properties', 'DependsOn'], id);
    if (r.Type === DS) streams[id] = mapDeliveryStream(r.Properties, resources, `${id}.Properties`);
    else prereqs[id] = mapPrereq(r.Type, r.Properties, resources, `${id}.Properties`);
  }
  if (!Object.keys(streams).length) throw new MapperError(`no ${DS} in the template`);
  // 参照は作る順で前にあるものだけ（同じ段の中は論理 ID 順）
  const rank = (id: string): [number, string] => [ORDER[prereqs[id].kind], id];
  const before = (a: string, b: string) => { const [x, y] = [rank(a), rank(b)]; return x[0] < y[0] || (x[0] === y[0] && x[1] < y[1]); };
  for (const [id, p] of Object.entries(prereqs)) {
    for (const t of tokensIn(JSON.stringify(p))) {
      // ロールのポリシーは名前で何でも指せる（作る前の ARN でも IAM は受け付ける）
      if (!prereqs[t] || (!before(t, id) && p.kind !== 'role' && p.kind !== 'policy')) throw new MapperError(`${id}: references ${t}, which cannot be created before it`);
    }
  }
  for (const [id, s] of Object.entries(streams)) {
    for (const t of tokensIn(JSON.stringify(s))) if (!prereqs[t]) throw new MapperError(`${id}: references ${t}, which is not a prerequisite`);
  }
  return { prereqs, streams };
}

export const toApiInput = (template: any): unknown => plan(template);

// ---------------------------------------------------------------- emulator call

interface Clients {
  firehose: FirehoseClient; s3: S3Client; iam: IAMClient; kinesis: KinesisClient; kms: KMSClient;
  logs: CloudWatchLogsClient; glue: GlueClient; sm: SecretsManagerClient; lambda: LambdaClient;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    const h1 = { ...cfg, requestHandler: new NodeHttpHandler(cfg.requestHandler) };
    c = {
      firehose: new FirehoseClient(h1), s3: new S3Client({ ...cfg, forcePathStyle: true }), iam: new IAMClient(cfg), kinesis: new KinesisClient(h1),
      kms: new KMSClient(cfg), logs: new CloudWatchLogsClient(h1), glue: new GlueClient(cfg), sm: new SecretsManagerClient(cfg), lambda: new LambdaClient(cfg),
    };
    const host = new URL(conn.endpoint).hostname;
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const LOWER = 'abcdefghijklmnopqrstuvwxyz0123456789';

/** CloudFormation の生成名と同じ形（cdkpf-<論理 ID>-<乱数>、max 文字まで）。 */
export function generatedName(id: string, max = 64, lower = false): string {
  const suffix = randomBytes(5).toString('hex').toUpperCase();
  const s = `${`cdkpf-${id}`.slice(0, max - suffix.length - 1)}-${suffix}`;
  return lower ? s.toLowerCase() : s;
}

/** 名前の英数字を乱数の英数字に替える（長さと英数字以外の文字は保つ）。 */
export function renameLiteral(name: string, lower = false): string {
  const bytes = randomBytes(name.length);
  const al = lower ? LOWER : ALNUM;
  return name.replace(/[A-Za-z0-9]/g, (_c: string, i: number) => al[bytes[i] % al.length]);
}

/** トークンとテンプレートのアカウントを、エミュレータの値に置き換える（ローカル化）。 */
export function substitute(s: string, account: string, made: Record<string, { ref: string; arn: string }>): string {
  return s.split(ACCOUNT_TOKEN).join(account)
    .replace(TOKEN_RE, (m: string, kind: string, id: string) => (made[id] ? (kind === 'arn' ? made[id].arn : made[id].ref) : m))
    .replace(new RegExp(`(arn:aws:[a-z0-9-]*:[a-z0-9-]*:)${TEMPLATE_ACCOUNT}(:)`, 'g'), `$1${account}$2`);
}

/** ローカル化した入力の中の、テンプレートに無い自分のアカウントの資源（ロール・ストリーム・バケット）。 */
export function placeholdersIn(s: string, account: string): { roles: string[]; streams: string[]; buckets: string[] } {
  const uniq = (re: RegExp) => [...new Set([...s.matchAll(re)].map((m) => m[1]))].sort();
  return {
    roles: uniq(new RegExp(`arn:aws:iam::${account}:role/([A-Za-z0-9+=,.@_-]{1,64})(?=")`, 'g')),
    streams: uniq(new RegExp(`arn:aws:kinesis:${REGION}:${account}:stream/([A-Za-z0-9_.-]{1,128})(?=")`, 'g')),
    buckets: uniq(/arn:aws:s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?=")/g),
  };
}

/** 接続ごとのエミュレータのアカウント（STS が無いので、使い捨てのロールの ARN から読む）。 */
const accounts = new WeakMap<EmulatorConnection, Promise<string>>();
function accountOf(conn: EmulatorConnection): Promise<string> {
  let a = accounts.get(conn);
  if (!a) {
    a = (async () => {
      const iam = clients(conn).iam;
      const name = `cdkpf-acct-${randomBytes(6).toString('hex')}`;
      const arn = (await iam.send(new CreateRoleCommand({ RoleName: name, AssumeRolePolicyDocument: TRUST_FIREHOSE }))).Role?.Arn ?? '';
      await iam.send(new DeleteRoleCommand({ RoleName: name })).catch(() => undefined);
      const account = /^arn:aws:iam::(\d{12}):/.exec(arn)?.[1];
      if (!account) throw new Error(`emulator-sweep: cannot read the account from ${arn}`);
      return account;
    })();
    accounts.set(conn, a);
  }
  return a;
}

const TRUST_FIREHOSE = JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'firehose.amazonaws.com' }, Action: 'sts:AssumeRole' }] });
const ALLOW_ALL = JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] });

/** 接続ごとに 1 度だけ作るもの（KMS キーは入力ごと、アカウントにある前提の資源は名前ごと）。 */
interface Shared { keys: Map<string, string>; roles: Set<string>; streams: Set<string>; buckets: Set<string> }
const sharedCache = new WeakMap<EmulatorConnection, Shared>();
function shared(conn: EmulatorConnection): Shared {
  let s = sharedCache.get(conn);
  if (!s) { s = { keys: new Map(), roles: new Set(), streams: new Set(), buckets: new Set() }; sharedCache.set(conn, s); }
  return s;
}

/** 送った入力を DescribeDeliveryStream の形にする（往復の比較用）。 */
export const DESCRIPTION_OF: Readonly<Record<string, string>> = {
  S3DestinationConfiguration: 'S3DestinationDescription',
  ExtendedS3DestinationConfiguration: 'ExtendedS3DestinationDescription',
  RedshiftDestinationConfiguration: 'RedshiftDestinationDescription',
  ElasticsearchDestinationConfiguration: 'ElasticsearchDestinationDescription',
  AmazonopensearchserviceDestinationConfiguration: 'AmazonopensearchserviceDestinationDescription',
  SplunkDestinationConfiguration: 'SplunkDestinationDescription',
  HttpEndpointDestinationConfiguration: 'HttpEndpointDestinationDescription',
  AmazonOpenSearchServerlessDestinationConfiguration: 'AmazonOpenSearchServerlessDestinationDescription',
  SnowflakeDestinationConfiguration: 'SnowflakeDestinationDescription',
  IcebergDestinationConfiguration: 'IcebergDestinationDescription',
};
const SOURCE_OF: Readonly<Record<string, string>> = {
  KinesisStreamSourceConfiguration: 'KinesisStreamSourceDescription',
  MSKSourceConfiguration: 'MSKSourceDescription',
  DatabaseSourceConfiguration: 'DatabaseSourceDescription',
  DirectPutSourceConfiguration: 'DirectPutSourceDescription',
};
/** Describe が返さない（秘密の）項目。 */
const SECRET_FIELDS = new Set(['Password', 'PrivateKey', 'KeyPassphrase', 'AccessKey', 'HECToken']);

function describedAs(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(describedAs);
  if (!isObj(v)) return v;
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) {
    if (SECRET_FIELDS.has(k)) continue;
    const name = k === 'S3Configuration' ? 'S3DestinationDescription' : k === 'S3BackupConfiguration' ? 'S3BackupDescription' : k;
    out[name] = describedAs(x);
  }
  return out;
}

/**
 * プロセッサの Parameters（{ParameterName, ParameterValue} のリスト）を名前 -> 値のマップにする。サービスは書いていない
 * パラメータを既定値で足して返す（Lambda なら NumberOfRetries / BufferSizeInMBs / ...。エミュレータも同じ、実測 1.0.1111）ので、
 * リストのままでは長さが合わない。
 */
export function byParameterName(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(byParameterName);
  if (!isObj(v)) return v;
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) {
    out[k] = k === 'Parameters' && Array.isArray(x) && x.every((e) => isObj(e) && typeof e.ParameterName === 'string')
      ? Object.fromEntries(x.map((e: any) => [e.ParameterName, e.ParameterValue]))
      : byParameterName(x);
  }
  return out;
}

export function expectedDescription(input: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { DeliveryStreamType: input.DeliveryStreamType ?? 'DirectPut' };
  const dests = Object.keys(input).filter((k) => DESCRIPTION_OF[k]);
  if (dests.length === 1) out.Destinations = [{ [DESCRIPTION_OF[dests[0]]]: describedAs(input[dests[0]]) }];
  const sources = Object.keys(input).filter((k) => SOURCE_OF[k]);
  if (sources.length === 1) out.Source = { [SOURCE_OF[sources[0]]]: describedAs(input[sources[0]]) };
  if (isObj(input.DeliveryStreamEncryptionConfigurationInput)) out.DeliveryStreamEncryptionConfiguration = input.DeliveryStreamEncryptionConfigurationInput;
  return out;
}

const TERMINAL_OK = 'ACTIVE';

/**
 * 同じ API 入力の答えは接続ごとに覚えておく。ルールの pass テンプレートの多くが同じ形なので、変異体の多くは
 * ルールをまたいで同じ入力になる（mutate の重複排除はルールの中だけ）。名前は呼ぶたびに乱数だが、答えの文面は
 * unname で元に戻してあるので同じになる。inconclusive は覚えない。
 */
const outcomeCache = new WeakMap<EmulatorConnection, Map<string, EmulatorOutcome>>();

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let p: FirehosePlan;
  try {
    p = plan(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  let cache = outcomeCache.get(conn);
  if (!cache) { cache = new Map(); outcomeCache.set(conn, cache); }
  const key = JSON.stringify(canonicalJson(p));
  const hit = cache.get(key);
  if (hit) return hit;
  const o = await callOnce(conn, p);
  if (o.outcome !== 'inconclusive') cache.set(key, o);
  return o;
}

async function callOnce(conn: EmulatorConnection, p: FirehosePlan): Promise<EmulatorOutcome> {
  const c = clients(conn);
  let account: string;
  try {
    account = await accountOf(conn);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'account', errorMessage: String((e as Error).message) };
  }
  const inconclusive = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const sh = shared(conn);
  const cleanup: (() => Promise<unknown>)[] = [];
  const made: Record<string, { ref: string; arn: string }> = {};
  /** 論理 ID -> [テンプレートの名前, 送った名前]（エラー文面を元に戻す用）。 */
  const names: [string, string][] = [];
  const sub = (s: string) => substitute(s, account, made);
  const unname = (o: EmulatorOutcome): EmulatorOutcome => {
    if (o.errorMessage === undefined) return o;
    let m = o.errorMessage;
    for (const [from, to] of names) m = m.split(to).join(from);
    return { ...o, errorMessage: m };
  };
  const nameFor = (id: string, given: string | undefined, max: number, lower = false): string => {
    const n = given === undefined ? generatedName(id, max, lower) : renameLiteral(given, lower);
    names.push([given ?? `<generated:${id}>`, n]);
    return n;
  };
  try {
    // ---- テンプレートの前提リソース
    const order = Object.keys(p.prereqs).sort((a, b) => ORDER[p.prereqs[a].kind] - ORDER[p.prereqs[b].kind] || (a < b ? -1 : 1));
    // ロールの名前と ARN は先に決めておく（ポリシーが作る前のロールを指せるように）
    for (const id of order) {
      const q = p.prereqs[id];
      if (q.kind === 'role') { const n = nameFor(id, q.name, 64); made[id] = { ref: n, arn: `arn:aws:iam::${account}:role/${n}` }; }
    }
    let policiesPut = false;
    const rolePolicies = async () => {
      if (policiesPut) return;
      policiesPut = true;
      for (const id of order) {
        const q = p.prereqs[id];
        if (q.kind !== 'role') continue;
        const n = made[id].ref;
        for (const pol of q.policies) {
          await c.iam.send(new PutRolePolicyCommand({ RoleName: n, PolicyName: pol.name, PolicyDocument: sub(pol.document) }));
          cleanup.push(() => c.iam.send(new DeleteRolePolicyCommand({ RoleName: n, PolicyName: pol.name })));
        }
      }
    };
    for (const id of order) {
      const q = p.prereqs[id];
      try {
        switch (q.kind) {
          case 'key': {
            const input = JSON.parse(sub(JSON.stringify(q.input)));
            const k = JSON.stringify(canonicalJson(input));
            let keyId = sh.keys.get(k);
            if (!keyId) {
              keyId = String((await c.kms.send(new CreateKeyCommand(input))).KeyMetadata?.KeyId);
              sh.keys.set(k, keyId);
            }
            made[id] = { ref: keyId, arn: `arn:aws:kms:${REGION}:${account}:key/${keyId}` };
            break;
          }
          case 'bucket': {
            const n = nameFor(id, q.name, 63, true);
            await c.s3.send(new CreateBucketCommand({ Bucket: n }));
            cleanup.push(() => c.s3.send(new DeleteBucketCommand({ Bucket: n })));
            made[id] = { ref: n, arn: `arn:aws:s3:::${n}` };
            break;
          }
          case 'role': {
            const n = made[id].ref;
            await c.iam.send(new CreateRoleCommand({ RoleName: n, AssumeRolePolicyDocument: sub(q.assume), Description: q.description }));
            cleanup.push(() => c.iam.send(new DeleteRoleCommand({ RoleName: n })));
            break;
          }
          case 'policy':
            await rolePolicies();
            for (const r of q.roles.map(sub)) {
              await c.iam.send(new PutRolePolicyCommand({ RoleName: r, PolicyName: q.name, PolicyDocument: sub(q.document) }));
              cleanup.push(() => c.iam.send(new DeleteRolePolicyCommand({ RoleName: r, PolicyName: q.name })));
            }
            made[id] = { ref: q.name, arn: '' };
            break;
          case 'logGroup': {
            const n = q.name === undefined ? nameFor(id, undefined, 512) : sub(q.name);
            await c.logs.send(new CreateLogGroupCommand({ logGroupName: n }));
            cleanup.push(() => c.logs.send(new DeleteLogGroupCommand({ logGroupName: n })));
            made[id] = { ref: n, arn: `arn:aws:logs:${REGION}:${account}:log-group:${n}:*` };
            break;
          }
          case 'logStream': {
            const n = q.name === undefined ? nameFor(id, undefined, 512) : sub(q.name);
            await c.logs.send(new CreateLogStreamCommand({ logGroupName: sub(q.group), logStreamName: n }));
            made[id] = { ref: n, arn: '' };
            break;
          }
          case 'stream': {
            const n = nameFor(id, q.name, 128);
            await c.kinesis.send(new CreateStreamCommand({ StreamName: n, ...q.input }));
            cleanup.push(() => c.kinesis.send(new DeleteStreamCommand({ StreamName: n, EnforceConsumerDeletion: true })));
            await waitStream(c.kinesis, n);
            made[id] = { ref: n, arn: `arn:aws:kinesis:${REGION}:${account}:stream/${n}` };
            break;
          }
          case 'glueDatabase': {
            const input = JSON.parse(sub(JSON.stringify(q.input)));
            const catalogId = q.catalogId === undefined ? undefined : sub(q.catalogId);
            // 前の呼び出しが消し損ねた同名のデータベースは消してから作る（名前はテンプレートのまま）
            await c.glue.send(new DeleteDatabaseCommand({ CatalogId: catalogId, Name: input.Name })).catch(() => undefined);
            await c.glue.send(new CreateDatabaseCommand({ CatalogId: catalogId, DatabaseInput: input }));
            cleanup.push(() => c.glue.send(new DeleteDatabaseCommand({ CatalogId: catalogId, Name: input.Name })));
            made[id] = { ref: input.Name, arn: '' };
            break;
          }
          case 'glueTable': {
            const input = JSON.parse(sub(JSON.stringify(q.input)));
            await c.glue.send(new CreateTableCommand({ CatalogId: q.catalogId === undefined ? undefined : sub(q.catalogId), DatabaseName: sub(q.database), TableInput: input }));
            made[id] = { ref: input.Name, arn: '' };
            break;
          }
          case 'secret': {
            const n = nameFor(id, q.name, 256);
            const arn = (await c.sm.send(new CreateSecretCommand({ Name: n, SecretString: sub(q.value) }))).ARN ?? '';
            cleanup.push(() => c.sm.send(new DeleteSecretCommand({ SecretId: arn, ForceDeleteWithoutRecovery: true })));
            made[id] = { ref: arn, arn };
            break;
          }
          case 'function': {
            const n = nameFor(id, q.name, 64);
            const r = await c.lambda.send(new CreateFunctionCommand({
              FunctionName: n, Role: sub(q.role), Runtime: q.runtime as any, Handler: q.handler,
              Code: { ZipFile: zipOne('index.py', q.code) }, ...(q.timeout === undefined ? {} : { Timeout: q.timeout }),
            }));
            cleanup.push(() => c.lambda.send(new DeleteFunctionCommand({ FunctionName: n })));
            made[id] = { ref: n, arn: r.FunctionArn ?? `arn:aws:lambda:${REGION}:${account}:function:${n}` };
            break;
          }
        }
      } catch (e) {
        return unname(inconclusive(`prerequisite ${id}`, e));
      }
    }
    try {
      await rolePolicies();
    } catch (e) {
      return unname(inconclusive('prerequisite role policies', e));
    }
    // ---- アカウントにある前提の資源（ローカル化した ARN がテンプレートに無いものを指すとき）
    const inputs: Record<string, { name: string; input: Record<string, unknown> }> = {};
    for (const [id, s] of Object.entries(p.streams)) {
      const n = nameFor(id, s.DeliveryStreamName, 64);
      inputs[id] = { name: n, input: JSON.parse(sub(JSON.stringify(s.input))) };
    }
    const mine = new Set(Object.values(made).map((m) => m.ref));
    const ph = placeholdersIn(JSON.stringify(Object.values(inputs).map((x) => x.input)), account);
    // 前の sweep プロセスが同じエミュレータに作ったものは、そのまま使う
    const exists = (e: any) => {
      if (!/AlreadyExists|AlreadyOwnedByYou|ResourceInUse/.test(String(serviceError(e)?.code ?? ''))) throw e;
    };
    try {
      for (const r of ph.roles.filter((x) => !mine.has(x) && !sh.roles.has(x))) {
        await c.iam.send(new CreateRoleCommand({ RoleName: r, AssumeRolePolicyDocument: TRUST_FIREHOSE })).catch(exists);
        await c.iam.send(new PutRolePolicyCommand({ RoleName: r, PolicyName: 'cdkpf-all', PolicyDocument: ALLOW_ALL }));
        sh.roles.add(r);
      }
      for (const s of ph.streams.filter((x) => !mine.has(x) && !sh.streams.has(x))) {
        await c.kinesis.send(new CreateStreamCommand({ StreamName: s, ShardCount: 1 })).catch(exists);
        await waitStream(c.kinesis, s);
        sh.streams.add(s);
      }
      for (const b of ph.buckets.filter((x) => !mine.has(x) && !sh.buckets.has(x))) {
        await c.s3.send(new CreateBucketCommand({ Bucket: b })).catch(exists);
        sh.buckets.add(b);
      }
    } catch (e) {
      return unname(inconclusive('placeholder', e));
    }
    // ---- 配信ストリーム
    const expected: Record<string, unknown> = {};
    const actual: Record<string, unknown> = {};
    for (const [id, { name, input }] of Object.entries(inputs)) {
      try {
        await c.firehose.send(new CreateDeliveryStreamCommand({ DeliveryStreamName: name, ...input } as any));
      } catch (e) {
        const se = serviceError(e);
        if (!se) return unname(inconclusive(`create_delivery_stream ${id}`, e));
        if (se.status === 501 || se.code === 'NotImplemented' || se.code === 'UnknownOperationException') {
          return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        }
        if (se.status >= 500) return unname(inconclusive(`create_delivery_stream ${id}`, e));
        return unname({ outcome: 'rejected', stage: `create_delivery_stream ${id}`, errorCode: se.code, errorMessage: se.message });
      }
      cleanup.push(() => c.firehose.send(new DeleteDeliveryStreamCommand({ DeliveryStreamName: name, AllowForceDelete: true })));
      let d: any;
      try {
        // エミュレータは作成から約 3 秒たってから ACTIVE にする（実測 1.0.1111）。本物の AWS で CREATING_FAILED に
        // なるのはストリームの暗号化（KMS キーの検査）なので、待つのはそのときだけ（4400 変異体を毎回 3 秒待つと数時間かかる）。ほかは CREATING のまま往復を読む
        // （Describe は CREATING の間も送り先を返す）。
        const wait = input.DeliveryStreamEncryptionConfigurationInput !== undefined;
        for (let i = 0; i < 150; i++) {
          d = (await c.firehose.send(new DescribeDeliveryStreamCommand({ DeliveryStreamName: name }))).DeliveryStreamDescription;
          if (d?.DeliveryStreamStatus !== 'CREATING' || !wait) break;
          await sleep(100);
        }
      } catch (e) {
        return unname(inconclusive(`describe ${id}`, e));
      }
      if (d?.DeliveryStreamStatus !== TERMINAL_OK && !(d?.DeliveryStreamStatus === 'CREATING' && input.DeliveryStreamEncryptionConfigurationInput === undefined)) {
        const f = d?.FailureDescription ?? d?.DeliveryStreamEncryptionConfiguration?.FailureDescription;
        if (d?.DeliveryStreamStatus === 'CREATING_FAILED') {
          return unname({ outcome: 'rejected', stage: `creating_failed ${id}`, errorCode: String(f?.Type ?? 'CREATING_FAILED'), errorMessage: String(f?.Details ?? '') });
        }
        return unname({ outcome: 'inconclusive', stage: `wait ${id}`, errorMessage: `status ${d?.DeliveryStreamStatus}` });
      }
      const tags = input.Tags as { Key: string; Value?: string }[] | undefined;
      expected[id] = { ...expectedDescription(input), ...(tags ? { tags: Object.fromEntries(tags.map((t) => [t.Key, t.Value ?? ''])) } : {}) };
      try {
        const a: Record<string, unknown> = {
          DeliveryStreamType: d.DeliveryStreamType,
          Destinations: d.Destinations,
          ...(d.Source ? { Source: d.Source } : {}),
          ...(d.DeliveryStreamEncryptionConfiguration ? { DeliveryStreamEncryptionConfiguration: d.DeliveryStreamEncryptionConfiguration } : {}),
        };
        if (tags) {
          const got = (await c.firehose.send(new ListTagsForDeliveryStreamCommand({ DeliveryStreamName: name }))).Tags ?? [];
          a.tags = Object.fromEntries(got.map((t) => [t.Key, t.Value ?? '']));
        }
        actual[id] = a;
      } catch (e) {
        return unname(inconclusive('read_back', e));
      }
    }
    return { outcome: 'accepted', roundTripMismatches: subsetMismatches(canonicalJson(byParameterName(expected)), canonicalJson(byParameterName(actual))) };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

async function waitStream(k: KinesisClient, name: string): Promise<void> {
  for (let i = 0; i < 100; i++) {
    const st = (await k.send(new DescribeStreamSummaryCommand({ StreamName: name }))).StreamDescriptionSummary?.StreamStatus;
    if (st === 'ACTIVE') return;
    await sleep(100);
  }
  throw new Error(`stream ${name} did not become ACTIVE`);
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象: 論理 ID 順で最初の配信ストリーム。 */
export function streamOf(template: any): string {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const ids = Object.keys(resources).filter((k) => resources[k]?.Type === DS).sort();
  if (!ids.length) throw new MapperError(`no ${DS} in the template`);
  return ids[0];
}

/** 配信ストリームの送り先の項目名（1 つ目）。 */
export function destinationOf(props: Record<string, any>): string | undefined {
  return Object.keys(props).find((k) => DESCRIPTION_OF[k]);
}

type P = Record<string, any>;
type Gen = Iterable<readonly [string, P, P?]>;

const set = (base: P, f: (p: P) => void): P => { const p = clone(base); f(p); return p; };

// ---------------------------------------------------------------- mutants

const LAMBDA = { 'Fn::Sub': 'arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:cdkpf-noop' };
const KMS_OTHER_REGION = 'arn:aws:kms:us-west-2:123456789012:key/11111111-2222-3333-4444-555555555555';
const KMS_MISSING = 'arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555';
/** 変異体が足す前提リソース（論理 ID は元のテンプレートと重ならない名前）。 */
const EXTRA: Record<string, any> = {
  CdkpfKey: { Type: KEY, Properties: {} },
  CdkpfSrc: { Type: STREAM, Properties: { ShardCount: 1 } },
  CdkpfSrcRole: {
    Type: ROLE,
    Properties: {
      AssumeRolePolicyDocument: JSON.parse(TRUST_FIREHOSE),
      Policies: [{ PolicyName: 'src', PolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'kinesis:*', Resource: '*' }] } }],
    },
  },
  CdkpfLogs: { Type: LOG_GROUP, Properties: {} },
  CdkpfLogStream: { Type: LOG_STREAM, Properties: { LogGroupName: { Ref: 'CdkpfLogs' } } },
};

/** S3 系の送り先（ExtendedS3 / S3）の変異。 */
function* gS3(base: P, dest: string): Gen {
  const d = (f: (c: P) => void): P => set(base, (p) => f(p[dest]));
  for (const k of Object.keys(base[dest] ?? {})) yield ['omission', d((c) => delete c[k])];
  for (const [s, i] of [[1, 0], [1, 60], [128, 900], [129, 60], [0, 60], [5, 901], [5, -1], [64, 60]]) {
    yield ['buffering', d((c) => { c.BufferingHints = { SizeInMBs: s, IntervalInSeconds: i }; })];
  }
  yield ['buffering', d((c) => { c.BufferingHints = { SizeInMBs: 5 }; })];
  yield ['buffering', d((c) => { c.BufferingHints = { IntervalInSeconds: 60 }; })];
  for (const f of ['UNCOMPRESSED', 'GZIP', 'ZIP', 'Snappy', 'HADOOP_SNAPPY', 'gzip', '']) yield ['compression', d((c) => { c.CompressionFormat = f; })];
  const prefixes: [string | undefined, string | undefined][] = [
    ['data/', undefined], ['data/', 'errors/'], ['!{timestamp:yyyy/MM/dd}/', undefined], ['!{timestamp:yyyy/MM/dd}/', 'errors/'],
    ['!{timestamp:yyyy/MM/dd}/', 'errors/!{firehose:error-output-type}/'], ['data/', 'errors/!{timestamp:yyyy}/'],
    ['!{firehose:random-string}/', 'errors/!{firehose:error-output-type}/'], ['!{firehose:error-output-type}/', 'e/!{firehose:error-output-type}/'],
    ['!{timestamp:}/', 'e/!{firehose:error-output-type}/'], ['!{timestamp:yyyy/', 'e/!{firehose:error-output-type}/'], ['!{nope:x}/', 'e/!{firehose:error-output-type}/'],
    ['!{partitionKeyFromQuery:k}/', 'e/!{firehose:error-output-type}/'], ['!{partitionKeyFromLambda:k}/', 'e/!{firehose:error-output-type}/'],
    ['a'.repeat(1024), undefined], ['a'.repeat(1025), undefined], ['', undefined], [undefined, 'errors/'], [undefined, ''],
    ['data/', 'e/!{firehose:error-output-type}/!{timestamp:yyyy}/'], ['/data', undefined], ['data/', 'e/!{partitionKeyFromQuery:k}/'],
  ];
  for (const [pre, err] of prefixes) {
    yield ['prefix', d((c) => {
      if (pre === undefined) delete c.Prefix; else c.Prefix = pre;
      if (err === undefined) delete c.ErrorOutputPrefix; else c.ErrorOutputPrefix = err;
    })];
  }
  for (const v of ['.json', '.gz', 'json', '.JSON', '.a b', '', '.' + 'a'.repeat(127), '.' + 'a'.repeat(128)]) yield ['file-extension', d((c) => { c.FileExtension = v; })];
  for (const v of ['UTC', 'Asia/Tokyo', 'America/New_York', 'Nope/Zone', 'utc', '', 'GMT+9']) yield ['time-zone', d((c) => { c.CustomTimeZone = v; })];
  // 動的パーティショニング（プレフィックスと、バッファの 64 MiB 下限・再試行の期間）
  const dp = (over: P, buf?: number, pre = 'data/!{partitionKeyFromQuery:k}/', err: string | undefined = 'errors/!{firehose:error-output-type}/') => d((c) => {
    c.DynamicPartitioningConfiguration = over;
    c.Prefix = pre;
    if (err === undefined) delete c.ErrorOutputPrefix; else c.ErrorOutputPrefix = err;
    if (buf !== undefined) c.BufferingHints = { SizeInMBs: buf, IntervalInSeconds: 60 };
    c.ProcessingConfiguration = {
      Enabled: true,
      Processors: [{ Type: 'MetadataExtraction', Parameters: [{ ParameterName: 'MetadataExtractionQuery', ParameterValue: '{k:.k}' }, { ParameterName: 'JsonParsingEngine', ParameterValue: 'JQ-1.6' }] }],
    };
  });
  for (const buf of [undefined, 63, 64, 128]) yield ['dynamic-partitioning', dp({ Enabled: true }, buf)];
  for (const dur of [0, 300, 7200, 7201, -1]) yield ['dynamic-partitioning', dp({ Enabled: true, RetryOptions: { DurationInSeconds: dur } }, 64)];
  yield ['dynamic-partitioning', dp({ Enabled: true }, 64, 'data/')];
  yield ['dynamic-partitioning', dp({ Enabled: true }, 64, 'data/!{partitionKeyFromQuery:k}/', undefined)];
  yield ['dynamic-partitioning', dp({ Enabled: true }, 64, 'data/!{partitionKeyFromQuery:other}/')];
  yield ['dynamic-partitioning', dp({ Enabled: true }, 64, 'data/!{partitionKeyFromLambda:k}/')];
  yield ['dynamic-partitioning', dp({ Enabled: false }, 64)];
  yield ['dynamic-partitioning', d((c) => { c.DynamicPartitioningConfiguration = { Enabled: true }; c.BufferingHints = { SizeInMBs: 64, IntervalInSeconds: 60 }; })];
  // 処理（プロセッサの種類・パラメータ・個数）
  const proc = (procs: unknown[], enabled: unknown = true) => d((c) => { c.ProcessingConfiguration = { Enabled: enabled, Processors: procs }; });
  const lam = (...params: [string, unknown][]) => ({ Type: 'Lambda', Parameters: [{ ParameterName: 'LambdaArn', ParameterValue: LAMBDA }, ...params.map(([n, v]) => ({ ParameterName: n, ParameterValue: v }))] });
  yield ['processing', proc([lam()])];
  yield ['processing', proc([lam()], false)];
  yield ['processing', proc([])];
  yield ['processing', proc([], false)];
  yield ['processing', proc([{ Type: 'Lambda', Parameters: [] }])];
  yield ['processing', proc([{ Type: 'Lambda', Parameters: [{ ParameterName: 'NumberOfRetries', ParameterValue: '3' }] }])];
  yield ['processing', proc([{ Type: 'Lambda' }])];
  yield ['processing', proc([lam(), lam()])];
  for (const v of ['0', '3', '300', '301', '-1', 'x']) yield ['processor-retries', proc([lam(['NumberOfRetries', v])])];
  for (const v of ['0.1', '0.2', '1', '3', '3.1', '4']) yield ['processor-buffer-size', proc([lam(['BufferSizeInMBs', v], ['BufferIntervalInSeconds', '60'])])];
  for (const v of ['59', '60', '900', '901']) yield ['processor-buffer-interval', proc([lam(['BufferSizeInMBs', '1'], ['BufferIntervalInSeconds', v])])];
  yield ['processor-buffer', proc([lam(['BufferSizeInMBs', '1'])])];
  yield ['processor-buffer', proc([lam(['BufferIntervalInSeconds', '60'])])];
  yield ['processor-params', proc([lam(['RoleArn', { 'Fn::GetAtt': ['R', 'Arn'] }])])];
  yield ['processor-params', proc([lam(['NoSuchParameter', '1'])])];
  yield ['processor-params', proc([lam(['NumberOfRetries', '1'], ['NumberOfRetries', '2'])])];
  yield ['processor-params', proc([lam(['Delimiter', 'Cg=='])])];
  yield ['processor-lambda', proc([{ Type: 'Lambda', Parameters: [{ ParameterName: 'LambdaArn', ParameterValue: 'not-an-arn' }] }])];
  yield ['processor-lambda', proc([{ Type: 'Lambda', Parameters: [{ ParameterName: 'LambdaArn', ParameterValue: 'arn:aws:lambda:us-west-2:123456789012:function:cdkpf-noop' }] }])];
  yield ['processor-lambda', proc([{ Type: 'Lambda', Parameters: [{ ParameterName: 'LambdaArn', ParameterValue: 'arn:aws:lambda:us-east-1:123456789012:function:cdkpf-noop:$LATEST' }] }])];
  const meta = (params: [string, string][]) => ({ Type: 'MetadataExtraction', Parameters: params.map(([n, v]) => ({ ParameterName: n, ParameterValue: v })) });
  yield ['processor-metadata', proc([meta([['MetadataExtractionQuery', '{k:.k}'], ['JsonParsingEngine', 'JQ-1.6']])])];
  yield ['processor-metadata', proc([meta([['MetadataExtractionQuery', '{k:.k}']])])];
  yield ['processor-metadata', proc([meta([['JsonParsingEngine', 'JQ-1.6']])])];
  yield ['processor-metadata', proc([meta([['MetadataExtractionQuery', '{k:.k}'], ['JsonParsingEngine', 'JQ-1.5']])])];
  yield ['processor-metadata', proc([meta([['MetadataExtractionQuery', '{k:.k}'], ['JsonParsingEngine', 'JQ-1.6']]), meta([['MetadataExtractionQuery', '{j:.j}'], ['JsonParsingEngine', 'JQ-1.6']])])];
  const deagg = (params: [string, string][]) => ({ Type: 'RecordDeAggregation', Parameters: params.map(([n, v]) => ({ ParameterName: n, ParameterValue: v })) });
  for (const ps of [[['SubRecordType', 'JSON']], [['SubRecordType', 'DELIMITED'], ['Delimiter', 'Cg==']], [['SubRecordType', 'DELIMITED']],
    [['SubRecordType', 'JSON'], ['Delimiter', 'Cg==']], [['SubRecordType', 'KPL']], [['SubRecordType', 'json']], []] as [string, string][][]) {
    yield ['processor-deaggregation', proc([deagg(ps)])];
  }
  yield ['processor-deaggregation', proc([deagg([['SubRecordType', 'JSON']]), lam()])];
  yield ['processor-append', proc([{ Type: 'AppendDelimiterToRecord' }])];
  yield ['processor-append', proc([{ Type: 'AppendDelimiterToRecord', Parameters: [{ ParameterName: 'Delimiter', ParameterValue: 'Cg==' }] }])];
  yield ['processor-decompression', proc([{ Type: 'Decompression', Parameters: [{ ParameterName: 'CompressionFormat', ParameterValue: 'GZIP' }] }])];
  yield ['processor-decompression', proc([{ Type: 'Decompression' }])];
  yield ['processor-decompression', proc([{ Type: 'Decompression', Parameters: [{ ParameterName: 'CompressionFormat', ParameterValue: 'ZIP' }] }])];
  yield ['processor-cwl', proc([{ Type: 'Decompression', Parameters: [{ ParameterName: 'CompressionFormat', ParameterValue: 'GZIP' }] },
    { Type: 'CloudWatchLogProcessing', Parameters: [{ ParameterName: 'DataMessageExtraction', ParameterValue: 'true' }] }])];
  yield ['processor-cwl', proc([{ Type: 'CloudWatchLogProcessing', Parameters: [{ ParameterName: 'DataMessageExtraction', ParameterValue: 'true' }] }])];
  yield ['processor-cwl', proc([{ Type: 'Decompression', Parameters: [{ ParameterName: 'CompressionFormat', ParameterValue: 'GZIP' }] },
    { Type: 'CloudWatchLogProcessing', Parameters: [{ ParameterName: 'DataMessageExtraction', ParameterValue: 'false' }] }])];
  yield ['processor-cwl', proc([{ Type: 'Decompression', Parameters: [{ ParameterName: 'CompressionFormat', ParameterValue: 'GZIP' }] },
    { Type: 'CloudWatchLogProcessing', Parameters: [{ ParameterName: 'DataMessageExtraction', ParameterValue: 'yes' }] }])];
  yield ['processor-type', proc([{ Type: 'NoSuchProcessor' }])];
  // ログ（名前の有無とロググループの実在）
  const logs: unknown[] = [
    { Enabled: true }, { Enabled: false }, { Enabled: true, LogGroupName: 'g' }, { Enabled: true, LogStreamName: 's' },
    { Enabled: true, LogGroupName: '/cdkpf/missing', LogStreamName: 's' }, { Enabled: false, LogGroupName: 'g', LogStreamName: 's' },
    { Enabled: true, LogGroupName: { Ref: 'CdkpfLogs' }, LogStreamName: { Ref: 'CdkpfLogStream' } },
  ];
  for (const l of logs) yield ['cloudwatch-logging', d((c) => { c.CloudWatchLoggingOptions = l; }), JSON.stringify(l).includes('Cdkpf') ? EXTRA : undefined];
  // S3 の暗号化
  const encs: unknown[] = [
    { NoEncryptionConfig: 'NoEncryption' }, { KMSEncryptionConfig: { AWSKMSKeyARN: { 'Fn::GetAtt': ['CdkpfKey', 'Arn'] } } },
    { KMSEncryptionConfig: { AWSKMSKeyARN: KMS_OTHER_REGION } }, { KMSEncryptionConfig: { AWSKMSKeyARN: KMS_MISSING } },
    { NoEncryptionConfig: 'NoEncryption', KMSEncryptionConfig: { AWSKMSKeyARN: { 'Fn::GetAtt': ['CdkpfKey', 'Arn'] } } }, {},
    { KMSEncryptionConfig: { AWSKMSKeyARN: 'not-an-arn' } },
  ];
  for (const e of encs) yield ['s3-encryption', d((c) => { c.EncryptionConfiguration = e; }), EXTRA];
  if (dest === 'ExtendedS3DestinationConfiguration') {
    // バックアップ
    const backup = { RoleARN: base[dest].RoleARN, BucketARN: base[dest].BucketARN };
    for (const [mode, b] of [['Enabled', backup], ['Enabled', undefined], ['Disabled', backup], ['Disabled', undefined], ['enabled', backup]] as [string, unknown][]) {
      yield ['s3-backup', d((c) => { c.S3BackupMode = mode; if (b === undefined) delete c.S3BackupConfiguration; else c.S3BackupConfiguration = b; })];
    }
    yield ['s3-backup', d((c) => { delete c.S3BackupMode; c.S3BackupConfiguration = backup; })];
    yield ['s3-backup', d((c) => { c.S3BackupMode = 'Enabled'; c.S3BackupConfiguration = { ...backup, Prefix: '!{timestamp:yyyy}/' }; })];
    yield ['s3-backup', d((c) => { c.S3BackupMode = 'Enabled'; c.S3BackupConfiguration = { ...backup, CompressionFormat: 'Snappy' }; })];
    // 形式変換（Glue の前提は作らないので、構造だけを変える）
    yield ['data-format', d((c) => { c.DataFormatConversionConfiguration = { Enabled: false }; })];
    yield ['data-format', d((c) => { c.DataFormatConversionConfiguration = { Enabled: true }; })];
  }
}

/** HTTP エンドポイントの送り先の変異。 */
function* gHttp(base: P): Gen {
  const k = 'HttpEndpointDestinationConfiguration';
  const d = (f: (c: P) => void): P => set(base, (p) => f(p[k]));
  for (const f of Object.keys(base[k] ?? {})) yield ['omission', d((c) => delete c[f])];
  for (const u of ['https://example.com/ingest', 'http://example.com/ingest', 'example.com', '', 'https://' + 'a'.repeat(990) + '.com', 'https://' + 'a'.repeat(1000) + '.com']) {
    yield ['http-url', d((c) => { c.EndpointConfiguration = { ...c.EndpointConfiguration, Url: u }; })];
  }
  for (const n of ['n', '', 'a'.repeat(256), 'a'.repeat(257)]) yield ['http-name', d((c) => { c.EndpointConfiguration = { ...c.EndpointConfiguration, Name: n }; })];
  for (const [s, i] of [[1, 60], [64, 60], [65, 60], [0, 60], [5, 0], [5, 900], [5, 901]]) yield ['http-buffering', d((c) => { c.BufferingHints = { SizeInMBs: s, IntervalInSeconds: i }; })];
  for (const dur of [0, 7200, 7201]) yield ['http-retry', d((c) => { c.RetryOptions = { DurationInSeconds: dur }; })];
  for (const m of ['AllData', 'FailedDataOnly', 'Enabled', '']) yield ['http-backup', d((c) => { c.S3BackupMode = m; })];
  const attr = (n: string, v = 'v') => ({ AttributeName: n, AttributeValue: v });
  const attrs: unknown[] = [[attr('a')], [attr('a'), attr('b')], [attr('a'), attr('a')], [attr('A'), attr('a')], [attr('')], [attr('a', '')], Array.from({ length: 51 }, (_, i) => attr(`a${i}`))];
  for (const a of attrs) yield ['http-attributes', d((c) => { c.RequestConfiguration = { ContentEncoding: 'NONE', CommonAttributes: a }; })];
  for (const e of ['GZIP', 'NONE', 'gzip']) yield ['http-encoding', d((c) => { c.RequestConfiguration = { ContentEncoding: e }; })];
}

/** 配信ストリーム全体（種類・ソース・暗号化・名前・タグ・送り先の数）の変異。 */
function* gStream(base: P, dest: string | undefined): Gen {
  for (const k of Object.keys(base)) yield ['omission', set(base, (p) => delete p[k])];
  for (const t of ['DirectPut', 'KinesisStreamAsSource', 'MSKAsSource', 'DatabaseAsSource', 'directput', '']) yield ['type', set(base, (p) => { p.DeliveryStreamType = t; })];
  const src = (over: P = {}) => ({ KinesisStreamARN: { 'Fn::GetAtt': ['CdkpfSrc', 'Arn'] }, RoleARN: { 'Fn::GetAtt': ['CdkpfSrcRole', 'Arn'] }, ...over });
  const sources: [string | undefined, unknown][] = [
    ['KinesisStreamAsSource', src()], [undefined, src()], ['DirectPut', src()], ['KinesisStreamAsSource', undefined],
    ['KinesisStreamAsSource', src({ KinesisStreamARN: 'arn:aws:kinesis:us-east-1:123456789012:stream/cdkpf-src' })],
    ['KinesisStreamAsSource', src({ KinesisStreamARN: 'arn:aws:kinesis:us-west-2:123456789012:stream/cdkpf-src' })],
    ['KinesisStreamAsSource', src({ KinesisStreamARN: 'not-an-arn' })],
    ['KinesisStreamAsSource', src({ RoleARN: 'arn:aws:iam::999988887777:role/other' })],
    ['KinesisStreamAsSource', { KinesisStreamARN: { 'Fn::GetAtt': ['CdkpfSrc', 'Arn'] } }],
  ];
  for (const [t, s] of sources) {
    yield ['kinesis-source', set(base, (p) => {
      if (t === undefined) delete p.DeliveryStreamType; else p.DeliveryStreamType = t;
      if (s === undefined) delete p.KinesisStreamSourceConfiguration; else p.KinesisStreamSourceConfiguration = s;
    }), EXTRA];
  }
  // ストリームの暗号化（キーの種類と ARN、Kinesis ソースとの組）
  const KEY_ARN = { 'Fn::GetAtt': ['CdkpfKey', 'Arn'] };
  const encs: unknown[] = [
    { KeyType: 'AWS_OWNED_CMK' }, { KeyType: 'CUSTOMER_MANAGED_CMK', KeyARN: KEY_ARN }, { KeyType: 'CUSTOMER_MANAGED_CMK' },
    { KeyType: 'AWS_OWNED_CMK', KeyARN: KEY_ARN }, { KeyARN: KEY_ARN }, { KeyType: 'CUSTOMER_MANAGED_CMK', KeyARN: KMS_OTHER_REGION },
    { KeyType: 'CUSTOMER_MANAGED_CMK', KeyARN: KMS_MISSING }, { KeyType: 'CUSTOMER_MANAGED_CMK', KeyARN: 'arn:aws:kms:us-east-1:123456789012:alias/aws/firehose' },
    { KeyType: 'customer_managed_cmk', KeyARN: KEY_ARN }, { KeyType: 'CUSTOMER_MANAGED_CMK', KeyARN: { Ref: 'CdkpfKey' } },
  ];
  for (const e of encs) yield ['stream-encryption', set(base, (p) => { p.DeliveryStreamEncryptionConfigurationInput = e; }), EXTRA];
  yield ['stream-encryption', set(base, (p) => {
    p.DeliveryStreamType = 'KinesisStreamAsSource'; p.KinesisStreamSourceConfiguration = src(); p.DeliveryStreamEncryptionConfigurationInput = { KeyType: 'AWS_OWNED_CMK' };
  }), EXTRA];
  for (const n of ['a', 'a'.repeat(64), 'a'.repeat(65), 'my-stream_1.x', 'a b', 'a/b', 'a:b', '', 'テスト']) yield ['name', set(base, (p) => { p.DeliveryStreamName = n; })];
  const tag = (k: string, v = 'v') => ({ Key: k, Value: v });
  const tags: unknown[] = [
    [tag('k')], Array.from({ length: 50 }, (_, i) => tag(`k${i}`)), Array.from({ length: 51 }, (_, i) => tag(`k${i}`)),
    [tag('k'.repeat(128))], [tag('k'.repeat(129))], [tag('k', 'v'.repeat(256))], [tag('k', 'v'.repeat(257))],
    [tag('aws:x')], [tag('')], [tag('k', '')], [{ Key: 'k' }], [tag('k'), tag('k', 'w')], [],
  ];
  for (const l of tags) yield ['tags', set(base, (p) => { p.Tags = l; })];
  for (const v of [0, 1, 100, 101]) yield ['direct-put-throughput', set(base, (p) => { p.DirectPutSourceConfiguration = { ThroughputHintInMBs: v }; })];
  if (dest) {
    // 送り先を 2 つ（ちょうど 1 つでなければならない）
    const s3 = { RoleARN: base[dest].RoleARN ?? base[dest].S3Configuration?.RoleARN, BucketARN: base[dest].BucketARN ?? base[dest].S3Configuration?.BucketARN };
    if (dest !== 'S3DestinationConfiguration') yield ['destinations', set(base, (p) => { p.S3DestinationConfiguration = s3; })];
    if (dest !== 'ExtendedS3DestinationConfiguration') yield ['destinations', set(base, (p) => { p.ExtendedS3DestinationConfiguration = s3; })];
    if (dest !== 'HttpEndpointDestinationConfiguration') {
      yield ['destinations', set(base, (p) => { p.HttpEndpointDestinationConfiguration = { EndpointConfiguration: { Url: 'https://example.com' }, S3Configuration: s3, RoleARN: s3.RoleARN }; })];
    }
    // S3 だけを送り先に（Extended と同じ中身）
    if (dest === 'ExtendedS3DestinationConfiguration') yield ['destinations', set(base, (p) => { delete p[dest]; p.S3DestinationConfiguration = s3; })];
  }
  // ロールの ARN（別のアカウント・別の形）
  if (dest && base[dest].RoleARN !== undefined) {
    for (const r of ['arn:aws:iam::999988887777:role/other', 'arn:aws:iam::123456789012:role/cdkpf-firehose', 'not-an-arn', 'arn:aws:iam::123456789012:user/u']) {
      yield ['role-arn', set(base, (p) => { p[dest].RoleARN = r; })];
    }
  }
  if (dest && base[dest].BucketARN !== undefined) {
    for (const b of ['arn:aws:s3:::cdkpf-missing-bucket', 'arn:aws:s3:::Bad_Bucket', 'arn:aws:s3:::', 'not-an-arn', 'arn:aws:s3:us-east-1:123456789012:cdkpf-x', 'cdkpf-x']) {
      yield ['bucket-arn', set(base, (p) => { p[dest].BucketARN = b; })];
    }
  }
}

/** 変異体のテンプレート（足す前提リソースはテンプレートに無いものだけ）。 */
export function withStreamProps(template: any, props: P, extra?: Record<string, any>): any {
  const t = clone(template);
  t.Resources[streamOf(template)].Properties = clone(props);
  if (extra) {
    const s = JSON.stringify(props);
    for (const [id, r] of Object.entries(extra)) {
      if (t.Resources[id] || !(s.includes(`"${id}"`) || (id === 'CdkpfLogs' && s.includes('CdkpfLogStream')))) continue;
      t.Resources[id] = clone(r);
    }
  }
  return t;
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const F = 'pf-firehose-';

export const firehoseDeliveryStream: ApiFamily = {
  name: 'firehose-deliverystream',
  resourceTypes: [DS],
  selectRules: (ids) => ids.filter((id) => id.startsWith(F)).sort(),
  translationLoss: {},
  notApplicable: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const base: P = clone(pass.Resources[streamOf(pass)].Properties ?? {});
    const dest = destinationOf(base);
    for (const [kind, p, extra] of gStream(base, dest)) yield [kind, withStreamProps(pass, p, extra)];
    if (dest === 'ExtendedS3DestinationConfiguration' || dest === 'S3DestinationConfiguration') {
      for (const [kind, p, extra] of gS3(base, dest)) yield [kind, withStreamProps(pass, p, extra)];
    }
    if (dest === 'HttpEndpointDestinationConfiguration') for (const [kind, p, extra] of gHttp(base)) yield [kind, withStreamProps(pass, p, extra)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const resources: Record<string, any> = template.Resources ?? {};
    const walk = function* (id: string, obj: any, at: string[]): Iterable<Mutant> {
      if (!isObj(obj)) return;
      for (const k of Object.keys(obj)) {
        const t = clone(template);
        let o = t.Resources[id].Properties;
        for (const a of at) o = o[a];
        delete o[k];
        yield [`remove ${id}.${[...at, k].join('.')}`, t];
        if (isObj(obj[k]) && at.length < 3) yield* walk(id, obj[k], [...at, k]);
      }
    };
    for (const [id, r] of Object.entries(resources)) if (r?.Type === DS) yield* walk(id, r.Properties, []);
    for (const id of Object.keys(resources)) {
      if (resources[id]?.Type === DS) continue;
      const t = clone(template);
      delete t.Resources[id];
      for (const r of Object.values<any>(t.Resources)) {
        if (r.DependsOn === id) delete r.DependsOn;
        else if (Array.isArray(r.DependsOn)) r.DependsOn = r.DependsOn.filter((x: string) => x !== id);
      }
      yield [`remove resource ${id}`, t];
    }
  },
  focus: (template) => {
    try {
      return plan(template).streams;
    } catch (e) {
      return String((e as Error).message);
    }
  },
};
