/**
 * emulator-sweep の EventBridge Pipes ファミリー（AWS::Pipes::Pipe -> CreatePipe、往復は DescribePipe）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの AWS::Pipes::Pipe を論理 ID 順にすべて CreatePipe し、
 * CREATING を抜けるまで DescribePipe で待つ（CloudFormation のハンドラも待つ）。CreatePipe の例外は拒否。
 * CREATE_FAILED は理由で分ける（エミュレータ 1.0.1111 で実測、2026-12-17）:
 *   - "does not have permissions to call ..." はロールの権限の不足。入力の検査（同期）は通ったあとで、AWS も作成の後で
 *     非同期に見るもの。ベンチの fail テンプレートはロールにポリシーを付けない（AWS は同期の検査で先に拒否する）ので、
 *     入力そのものは受理されたと数え、往復も確かめる
 *   - "Error occurs while ReceiveMessage on SQS" / "GetRecords on Kinesis" / "GetRecords on DynamoDB" はソースが無い。
 *     前提を作れなかった印なので inconclusive（stage source-lookup）
 *   - それ以外の CREATE_FAILED は拒否
 * エミュレータが見に行くのはソースとロールの権限と KmsKeyIdentifier だけ（ターゲット・エンリッチメント・ログの送り先・
 * DLQ は無くても RUNNING になる。実測）。
 *
 * 前提リソース（テンプレートにあるもの）:
 *   AWS::SQS::Queue      -> CreateQueue（呼び出しごとに名前に乱数を足す: 消した名前は 60 秒作れない）
 *   AWS::SNS::Topic      -> CreateTopic（.fifo かどうかが pf-pipes-target-sns-fifo に効く）
 *   AWS::IAM::Role       -> CreateRole + Policies を PutRolePolicy、ManagedPolicyArns を AttachRolePolicy（エミュレータは
 *                           ソースを読む権限を見る）
 *   AWS::Kinesis::Stream -> CreateStream（ACTIVE まで待つ。名前に乱数を足す）
 *   AWS::DynamoDB::Table -> CreateTable（StreamSpecification つき。StreamArn は作ってから埋める。名前に乱数を足す）
 *   AWS::KMS::Key        -> 接続ごとに 1 つだけ作って全部をそれに向ける（エミュレータは 500 キーまで）
 *   Lambda 関数・ステートマシン・イベントバス・API 送信先・接続・ロググループ・バケット・Firehose・シークレット ->
 *     形だけ正しい ARN / 名前のスタンドイン（エミュレータは在るかを見ない。実測）
 *   それ以外のタイプと Condition 付きのリソースは MapperError。
 * テンプレートに無いソース（Fn::Sub のリテラル ARN。fail テンプレートの書き方）はアカウントの状態なので、エミュレータの
 * アカウントの SQS キュー・Kinesis ストリームなら接続ごとに 1 度だけその ARN のリージョンに作って残す。
 *
 * プロパティの名前は CloudFormation と API でほぼ同じ（レジストリスキーマ aws-pipes-pipe と client-pipes 3.1192.0 の
 * モデルを突き合わせたもの、2026-12-17）。違うのは ECS の NetworkConfiguration.AwsvpcConfiguration（API は
 * awsvpcConfiguration）と、CapacityProviderStrategy / PlacementConstraints / PlacementStrategy / Overrides の
 * Environment / EnvironmentFiles / ResourceRequirements / EphemeralStorage / InferenceAcceleratorOverrides の中の項目
 * （API は先頭が小文字）だけ。StartingPositionTimestamp は Date にする。読み取り専用の項目（Arn、CurrentState ほか）と
 * モデルに無い項目は MapperError。Name が無ければ CloudFormation と同じく生成する（決定的な cdkpf-<論理 ID>）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTableCommand, DeleteTableCommand, DynamoDBClient } from '@aws-sdk/client-dynamodb';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AttachRolePolicyCommand, CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, DetachRolePolicyCommand, IAMClient, PutRolePolicyCommand,
} from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateStreamCommand, DeleteStreamCommand, DescribeStreamSummaryCommand, KinesisClient } from '@aws-sdk/client-kinesis';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateKeyCommand, KMSClient } from '@aws-sdk/client-kms';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as pipesSdk from '@aws-sdk/client-pipes';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreatePipeCommand, DeletePipeCommand, DescribePipeCommand, PipesClient } from '@aws-sdk/client-pipes';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTopicCommand, DeleteTopicCommand, SNSClient } from '@aws-sdk/client-sns';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateQueueCommand, DeleteQueueCommand, SQSClient } from '@aws-sdk/client-sqs';
// eslint-disable-next-line import/no-extraneous-dependencies
import { NodeHttpHandler } from '@smithy/node-http-handler';
import { MATCHERS, PATTERNS, PATTERN_STRINGS } from './events-rule';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

export const PIPE = 'AWS::Pipes::Pipe';
export const QUEUE = 'AWS::SQS::Queue';
export const TOPIC = 'AWS::SNS::Topic';
export const ROLE = 'AWS::IAM::Role';
export const STREAM = 'AWS::Kinesis::Stream';
export const TABLE = 'AWS::DynamoDB::Table';
export const KEY = 'AWS::KMS::Key';
/** エミュレータのアカウント（ARN に現れる値。1.0.1111 で実測）。 */
export const EMULATOR_ACCOUNT = '000000000000';
export const REGION = 'us-east-1';
const A = EMULATOR_ACCOUNT;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

/** 呼び出しの直前に埋める値（DynamoDB の StreamArn、共有の KMS キー）。 */
export const streamToken = (id: string) => `\${cdkpf:stream:${id}}`;
export const KEY_ID_TOKEN = '${cdkpf:key-id}';
export const KEY_ARN_TOKEN = '${cdkpf:key-arn}';

// ---------------------------------------------------------------- stand-ins and prerequisites

/** 形だけ正しい値のスタンドイン（エミュレータが在るかを見ないもの）。名前のプロパティがあればそれを使う。 */
const STAND_INS: Readonly<Record<string, { nameProp?: string; ref: 'name' | 'arn'; arn: (n: string) => string; attrs?: Record<string, (n: string) => string> }>> = {
  'AWS::Lambda::Function': { nameProp: 'FunctionName', ref: 'name', arn: (n) => `arn:aws:lambda:${REGION}:${A}:function:${n}` },
  'AWS::StepFunctions::StateMachine': { nameProp: 'StateMachineName', ref: 'arn', arn: (n) => `arn:aws:states:${REGION}:${A}:stateMachine:${n}`, attrs: { Name: (n) => n } },
  'AWS::Events::EventBus': { nameProp: 'Name', ref: 'name', arn: (n) => `arn:aws:events:${REGION}:${A}:event-bus/${n}`, attrs: { Name: (n) => n } },
  'AWS::Events::ApiDestination': { nameProp: 'Name', ref: 'name', arn: (n) => `arn:aws:events:${REGION}:${A}:api-destination/${n}/00000000-0000-0000-0000-000000000000` },
  'AWS::Events::Connection': {
    nameProp: 'Name',
    ref: 'name',
    arn: (n) => `arn:aws:events:${REGION}:${A}:connection/${n}/00000000-0000-0000-0000-000000000000`,
    attrs: { SecretArn: (n) => `arn:aws:secretsmanager:${REGION}:${A}:secret:events!connection/${n}/00000000-0000-0000-0000-000000000000-AbCdEf` },
  },
  'AWS::Logs::LogGroup': { nameProp: 'LogGroupName', ref: 'name', arn: (n) => `arn:aws:logs:${REGION}:${A}:log-group:${n}:*` },
  'AWS::S3::Bucket': { nameProp: 'BucketName', ref: 'name', arn: (n) => `arn:aws:s3:::${n.toLowerCase()}` },
  'AWS::KinesisFirehose::DeliveryStream': { nameProp: 'DeliveryStreamName', ref: 'name', arn: (n) => `arn:aws:firehose:${REGION}:${A}:deliverystream/${n}` },
  'AWS::SecretsManager::Secret': { nameProp: 'Name', ref: 'arn', arn: (n) => `arn:aws:secretsmanager:${REGION}:${A}:secret:${n}-AbCdEf`, attrs: { Id: (n) => `arn:aws:secretsmanager:${REGION}:${A}:secret:${n}-AbCdEf` } },
};

export interface Prereq {
  readonly logicalId: string;
  readonly kind: 'queue' | 'topic' | 'role' | 'stream' | 'table' | 'key';
  readonly name: string;
  readonly attributes?: Record<string, string>;
  readonly assumeRolePolicyDocument?: string;
  readonly policies?: { name: string; document: string }[];
  readonly managedPolicyArns?: string[];
  readonly path?: string;
  readonly description?: string;
  readonly shardCount?: number;
  readonly onDemand?: boolean;
  readonly table?: Record<string, unknown>;
}

export interface PipeCall { readonly logicalId: string; readonly input: Record<string, unknown> }
export interface PipesApiInput {
  readonly prereqs: Prereq[];
  readonly pipes: PipeCall[];
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/** 先頭を小文字にした名前で API が受ける構造体（ECS の入れ子）。 */
const LOWER_FIRST = new Set([
  'CapacityProviderStrategyItem', 'PlacementConstraint', 'PlacementStrategy', 'EcsEnvironmentVariable', 'EcsEnvironmentFile',
  'EcsResourceRequirement', 'EcsEphemeralStorage', 'EcsInferenceAcceleratorOverride',
]);
/** CloudFormation の名前と API の名前が違う項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  NetworkConfiguration: { AwsvpcConfiguration: 'awsvpcConfiguration' },
};
/** 読み取り専用（テンプレートに書けない）。 */
const READ_ONLY = ['Arn', 'CreationTime', 'CurrentState', 'LastModifiedTime', 'StateReason'];

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  // メンバーの [スキーマ, トレイト]
  if (Array.isArray(x) && x.length === 2 && (typeof x[0] === 'function' || typeof x[0] === 'number') && (isObj(x[1]) || typeof x[1] === 'number')) return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** CloudFormation の値（組み込み関数は解決済み）を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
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
    if (s === 4) {
      const d = typeof v === 'string' ? new Date(v) : undefined;
      if (!d || Number.isNaN(d.getTime())) throw new MapperError(`${where}: not a timestamp: ${JSON.stringify(v)}`);
      return d;
    }
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const renames = RENAMES[s[2]] ?? {};
    const lower = LOWER_FIRST.has(s[2]);
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const api = renames[k] ?? (lower ? k[0].toLowerCase() + k.slice(1) : k);
      const i = names.indexOf(api);
      // API の綴り（小文字の ECS 項目、awsvpcConfiguration）でそのまま書かれたものは CloudFormation が受けない
      if (i < 0 || (api === k && (lower || Object.values(renames).includes(api)))) throw new MapperError(`unhandled fields in ${where}: ${k}`);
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

// ---------------------------------------------------------------- mapper

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': A,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf-emu',
};

export class Mapper {
  readonly resources: Record<string, any>;
  readonly prereqs: Prereq[] = [];
  private readonly byId: Record<string, Prereq> = {};

  constructor(template: any) {
    this.resources = isObj(template?.Resources) ? template.Resources : {};
    for (const id of Object.keys(this.resources).sort()) {
      const res = this.resources[id];
      if (!isObj(res)) throw new MapperError(`${id}: not an object`);
      const extra = Object.keys(res).filter((k) => !['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy', 'Metadata'].includes(k));
      if (extra.length) throw new MapperError(`unhandled fields in ${id}: ${extra.sort().join(', ')}`);
      if (res.Properties !== undefined && !isObj(res.Properties)) throw new MapperError(`${id}.Properties: not an object`);
      if (res.Type === PIPE || STAND_INS[res.Type]) continue;
      const p = this.prereq(id, res.Type, res.Properties ?? {});
      this.prereqs.push(p);
      this.byId[id] = p;
    }
  }

  private only(o: Record<string, any>, allowed: readonly string[], where: string): void {
    const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  }

  private prereq(id: string, type: string, p: Record<string, any>): Prereq {
    const w = `${id}.Properties`;
    const str = (k: string) => this.str(p[k], `${w}.${k}`);
    const attr = (k: string) => { const s = this.scalar(p[k], `${w}.${k}`); return String(s); };
    switch (type) {
      case QUEUE: {
        this.only(p, ['QueueName', 'FifoQueue', 'ContentBasedDeduplication', 'DelaySeconds', 'MessageRetentionPeriod', 'VisibilityTimeout', 'MaximumMessageSize', 'ReceiveMessageWaitTimeSeconds'], w);
        const attributes: Record<string, string> = {};
        for (const k of ['FifoQueue', 'ContentBasedDeduplication', 'DelaySeconds', 'MessageRetentionPeriod', 'VisibilityTimeout', 'MaximumMessageSize', 'ReceiveMessageWaitTimeSeconds']) {
          if (p[k] !== undefined) attributes[k] = attr(k);
        }
        const fifo = attributes.FifoQueue === 'true';
        const name = p.QueueName !== undefined ? str('QueueName') : `cdkpf-${id}${fifo ? '.fifo' : ''}`;
        return { logicalId: id, kind: 'queue', name, ...(Object.keys(attributes).length ? { attributes } : {}) };
      }
      case TOPIC: {
        this.only(p, ['TopicName', 'FifoTopic', 'ContentBasedDeduplication'], w);
        const attributes: Record<string, string> = {};
        for (const k of ['FifoTopic', 'ContentBasedDeduplication']) if (p[k] !== undefined) attributes[k] = attr(k);
        const fifo = attributes.FifoTopic === 'true';
        const name = p.TopicName !== undefined ? str('TopicName') : `cdkpf-${id}${fifo ? '.fifo' : ''}`;
        return { logicalId: id, kind: 'topic', name, ...(Object.keys(attributes).length ? { attributes } : {}) };
      }
      case ROLE: {
        this.only(p, ['AssumeRolePolicyDocument', 'RoleName', 'Description', 'Policies', 'ManagedPolicyArns', 'Path'], w);
        if (!isObj(p.AssumeRolePolicyDocument)) throw new MapperError(`${w}.AssumeRolePolicyDocument: not an object`);
        const policies = p.Policies === undefined ? [] : Array.isArray(p.Policies) ? p.Policies : undefined;
        if (!policies) throw new MapperError(`${w}.Policies: not a list`);
        const managed = p.ManagedPolicyArns === undefined ? [] : Array.isArray(p.ManagedPolicyArns) ? p.ManagedPolicyArns : undefined;
        if (!managed) throw new MapperError(`${w}.ManagedPolicyArns: not a list`);
        return {
          logicalId: id,
          kind: 'role',
          name: p.RoleName !== undefined ? str('RoleName') : `cdkpf-${id}`,
          assumeRolePolicyDocument: JSON.stringify(this.json(p.AssumeRolePolicyDocument, `${w}.AssumeRolePolicyDocument`)),
          policies: policies.map((x: any, i: number) => {
            if (!isObj(x)) throw new MapperError(`${w}.Policies[${i}]: not an object`);
            this.only(x, ['PolicyName', 'PolicyDocument'], `${w}.Policies[${i}]`);
            return { name: this.str(x.PolicyName, `${w}.Policies[${i}].PolicyName`), document: JSON.stringify(this.json(x.PolicyDocument, `${w}.Policies[${i}].PolicyDocument`)) };
          }),
          managedPolicyArns: managed.map((x: unknown, i: number) => this.str(x, `${w}.ManagedPolicyArns[${i}]`)),
          ...(p.Path !== undefined ? { path: str('Path') } : {}),
          ...(p.Description !== undefined ? { description: str('Description') } : {}),
        };
      }
      case STREAM: {
        this.only(p, ['Name', 'ShardCount', 'StreamModeDetails', 'RetentionPeriodHours'], w);
        let onDemand = false;
        if (p.StreamModeDetails !== undefined) {
          if (!isObj(p.StreamModeDetails)) throw new MapperError(`${w}.StreamModeDetails: not an object`);
          this.only(p.StreamModeDetails, ['StreamMode'], `${w}.StreamModeDetails`);
          onDemand = this.str(p.StreamModeDetails.StreamMode, `${w}.StreamModeDetails.StreamMode`) === 'ON_DEMAND';
        }
        const shardCount = p.ShardCount !== undefined ? Number(this.scalar(p.ShardCount, `${w}.ShardCount`)) : 1;
        return { logicalId: id, kind: 'stream', name: p.Name !== undefined ? str('Name') : `cdkpf-${id}`, shardCount, onDemand };
      }
      case TABLE: {
        this.only(p, ['TableName', 'KeySchema', 'AttributeDefinitions', 'BillingMode', 'StreamSpecification', 'ProvisionedThroughput'], w);
        const table: Record<string, unknown> = {};
        for (const k of ['KeySchema', 'AttributeDefinitions', 'StreamSpecification', 'ProvisionedThroughput']) if (p[k] !== undefined) table[k] = this.json(p[k], `${w}.${k}`);
        if (p.BillingMode !== undefined) table.BillingMode = str('BillingMode');
        if (isObj(table.StreamSpecification)) table.StreamSpecification = { StreamEnabled: true, ...table.StreamSpecification };
        return { logicalId: id, kind: 'table', name: p.TableName !== undefined ? str('TableName') : `cdkpf-${id}`, table };
      }
      case KEY: {
        this.only(p, ['KeyPolicy', 'Description', 'EnableKeyRotation'], w);
        return { logicalId: id, kind: 'key', name: id };
      }
      default:
        throw new MapperError(`${id}: resource type ${type} is not mapped`);
    }
  }

  private standInName(id: string): string {
    const res = this.resources[id];
    const s = STAND_INS[res.Type];
    const n = s.nameProp !== undefined ? res.Properties?.[s.nameProp] : undefined;
    return n !== undefined ? this.str(n, `${id}.Properties.${s.nameProp}`) : `cdkpf-${id}`;
  }

  private attr(id: string, attr: string | undefined, where: string): string {
    const res = this.resources[id];
    if (!isObj(res)) throw new MapperError(`${where}: ${id} is not a resource of the template`);
    const s = STAND_INS[res.Type];
    if (s) {
      const n = this.standInName(id);
      if (attr === undefined) return s.ref === 'name' ? n : s.arn(n);
      if (attr === 'Arn') return s.arn(n);
      const f = s.attrs?.[attr];
      if (f) return f(n);
      throw new MapperError(`${where}: attribute ${attr} of ${id} (${res.Type}) is not mapped`);
    }
    const p = this.byId[id];
    if (!p) throw new MapperError(`${where}: ${id} (${res.Type}) cannot be referenced`);
    const table: Record<string, Record<string, string>> = {
      queue: { 'Arn': `arn:aws:sqs:${REGION}:${A}:${p.name}`, 'QueueName': p.name, '': `https://sqs.${REGION}.amazonaws.com/${A}/${p.name}`, 'QueueUrl': `https://sqs.${REGION}.amazonaws.com/${A}/${p.name}` },
      topic: { '': `arn:aws:sns:${REGION}:${A}:${p.name}`, 'TopicArn': `arn:aws:sns:${REGION}:${A}:${p.name}`, 'TopicName': p.name },
      role: { '': p.name, 'Arn': `arn:aws:iam::${A}:role/${p.name}` },
      stream: { '': p.name, 'Arn': `arn:aws:kinesis:${REGION}:${A}:stream/${p.name}` },
      table: { '': p.name, 'Arn': `arn:aws:dynamodb:${REGION}:${A}:table/${p.name}`, 'StreamArn': streamToken(id) },
      key: { '': KEY_ID_TOKEN, 'KeyId': KEY_ID_TOKEN, 'Arn': KEY_ARN_TOKEN },
    };
    const v = table[p.kind][attr ?? ''];
    if (v === undefined) throw new MapperError(`${where}: ${attr === undefined ? 'Ref' : `attribute ${attr}`} of ${id} (${p.kind}) is not mapped`);
    return v;
  }

  private pseudo(name: string, where: string): string {
    const v = PSEUDO[name];
    if (v === undefined) throw new MapperError(`${where}: pseudo parameter ${name} is not mapped`);
    return v;
  }

  /** 組み込み関数なら解いた文字列、そうでなければ undefined。 */
  private intrinsic(v: Record<string, any>, where: string): string | undefined {
    const keys = Object.keys(v);
    if (keys.length !== 1) {
      if (keys.some((k) => k === 'Ref' || k.startsWith('Fn::'))) throw new MapperError(`${where}: malformed intrinsic`);
      return undefined;
    }
    const [k] = keys;
    const x = v[k];
    if (k === 'Ref') {
      if (typeof x !== 'string') throw new MapperError(`${where}: Ref to a non-string`);
      return x.startsWith('AWS::') ? this.pseudo(x, where) : this.attr(x, undefined, where);
    }
    if (k === 'Fn::GetAtt') {
      const [id, a] = Array.isArray(x) ? x : typeof x === 'string' ? x.split('.') : [];
      if (typeof id !== 'string' || typeof a !== 'string') throw new MapperError(`${where}: malformed Fn::GetAtt`);
      return this.attr(id, a, where);
    }
    if (k === 'Fn::Sub') {
      if (typeof x !== 'string') throw new MapperError(`${where}: Fn::Sub with a variable map is not mapped`);
      return x.replace(/\$\{([^}!][^}]*)\}/g, (_m, name: string) => {
        if (name.startsWith('AWS::')) return this.pseudo(name, where);
        const [id, a] = name.split('.');
        return this.attr(id, a, where);
      });
    }
    if (k === 'Fn::Join') {
      if (!Array.isArray(x) || x.length !== 2 || typeof x[0] !== 'string' || !Array.isArray(x[1])) throw new MapperError(`${where}: malformed Fn::Join`);
      return x[1].map((p: unknown, i: number) => this.str(p, `${where}[${i}]`)).join(x[0]);
    }
    if (k.startsWith('Fn::') || k === 'Condition') throw new MapperError(`${where}: intrinsic ${k} is not mapped`);
    return undefined;
  }

  scalar(v: unknown, where: string): string | number | boolean {
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
    if (isObj(v)) {
      const r = this.intrinsic(v, where);
      if (r !== undefined) return r;
    }
    throw new MapperError(`${where}: not a scalar: ${JSON.stringify(v)}`);
  }

  str(v: unknown, where: string): string {
    const s = this.scalar(v, where);
    if (typeof s !== 'string') throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
    return s;
  }

  /** 任意の JSON。値の位置の組み込み関数だけ解く。 */
  json(v: unknown, where: string): unknown {
    if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
    if (Array.isArray(v)) return v.map((x, i) => this.json(x, `${where}[${i}]`));
    if (isObj(v)) {
      const r = this.intrinsic(v, where);
      if (r !== undefined) return r;
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.json(x, `${where}.${k}`)]));
    }
    throw new MapperError(`${where}: not JSON: ${String(v)}`);
  }

  pipe(id: string): PipeCall {
    const res = this.resources[id];
    const p = res.Properties ?? {};
    const w = `${id}.Properties`;
    const ro = Object.keys(p).filter((k) => READ_ONLY.includes(k));
    if (ro.length) throw new MapperError(`${w}: read-only properties ${ro.join(', ')}`);
    const resolved = this.json(p, w) as Record<string, unknown>;
    const input = toShape(resolved, (pipesSdk as any).CreatePipeRequest$, w) as Record<string, unknown>;
    if (input.Name === undefined) input.Name = `cdkpf-${id}`;
    return { logicalId: id, input };
  }
}

export function toApiInput(template: any): PipesApiInput {
  const m = new Mapper(template);
  const ids = Object.keys(m.resources).filter((k) => m.resources[k]?.Type === PIPE).sort();
  if (!ids.length) throw new MapperError(`no ${PIPE} in the template`);
  return { prereqs: m.prereqs, pipes: ids.map((id) => m.pipe(id)) };
}

/** JSONL・比較用: Date は ISO 文字列に。 */
const canonical = (v: unknown) => canonicalJson(v);

// ---------------------------------------------------------------- emulator call

interface Clients {
  pipes: PipesClient;
  iam: IAMClient;
  sns: SNSClient;
  kms: KMSClient;
  ddb: DynamoDBClient;
  sqs: (region: string) => SQSClient;
  kinesis: (region: string) => KinesisClient;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const reg = <T extends { middlewareStack: any }>(x: T): T => { localOnly(x, host); return x; };
    const sqs: Record<string, SQSClient> = {};
    const kin: Record<string, KinesisClient> = {};
    c = {
      pipes: reg(new PipesClient(clientConfig(conn))),
      iam: reg(new IAMClient({ ...clientConfig(conn), region: 'us-east-1' })),
      sns: reg(new SNSClient(clientConfig(conn))),
      kms: reg(new KMSClient(clientConfig(conn))),
      ddb: reg(new DynamoDBClient(clientConfig(conn))),
      sqs: (r) => (sqs[r] ??= reg(new SQSClient({ ...clientConfig(conn), region: r }))),
      // Kinesis の SDK は HTTP/2 で話そうとし、エミュレータは ALPN で断るので HTTP/1.1 のハンドラにする
      kinesis: (r) => (kin[r] ??= reg(new KinesisClient({
        ...clientConfig(conn), region: r, requestHandler: new NodeHttpHandler(clientConfig(conn).requestHandler),
      }))),
    };
    clientCache.set(conn, c);
  }
  return c;
}

/** 接続ごとの共有 KMS キーと、作ったアカウントの状態（リテラル ARN のソース）。 */
const sharedKeys = new WeakMap<EmulatorConnection, Promise<{ id: string; arn: string }>>();
const accountState = new WeakMap<EmulatorConnection, Map<string, Promise<void>>>();

function sharedKey(conn: EmulatorConnection): Promise<{ id: string; arn: string }> {
  let k = sharedKeys.get(conn);
  if (!k) {
    k = clients(conn).kms.send(new CreateKeyCommand({ Description: 'cdkpf pipes shared key' }))
      .then((r) => ({ id: String(r.KeyMetadata?.KeyId), arn: String(r.KeyMetadata?.Arn) }));
    k.catch(() => sharedKeys.delete(conn));
    sharedKeys.set(conn, k);
  }
  return k;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitStream(k: KinesisClient, name: string): Promise<void> {
  for (let i = 0; i < 60; i++) {
    const r = await k.send(new DescribeStreamSummaryCommand({ StreamName: name }));
    if (r.StreamDescriptionSummary?.StreamStatus === 'ACTIVE') return;
    await sleep(250);
  }
  throw new Error(`stream ${name} did not become ACTIVE`);
}

/** テンプレートに無いソースの ARN（エミュレータのアカウントの SQS / Kinesis）を接続ごとに 1 度だけ作る。 */
export function literalSource(arn: string): { service: 'sqs' | 'kinesis'; region: string; name: string } | undefined {
  const m = /^arn:aws:(sqs|kinesis):([a-z0-9-]+):(\d{12}):(.+)$/.exec(arn);
  if (!m || m[3] !== A) return undefined;
  if (m[1] === 'sqs') return /^[A-Za-z0-9_-]{1,80}(\.fifo)?$/.test(m[4]) ? { service: 'sqs', region: m[2], name: m[4] } : undefined;
  const s = /^stream\/([A-Za-z0-9_.-]{1,128})$/.exec(m[4]);
  return s ? { service: 'kinesis', region: m[2], name: s[1] } : undefined;
}

function ensureAccountSource(conn: EmulatorConnection, arn: string): Promise<void> | undefined {
  const src = literalSource(arn);
  if (!src) return undefined;
  let cache = accountState.get(conn);
  if (!cache) { cache = new Map(); accountState.set(conn, cache); }
  let p = cache.get(arn);
  if (!p) {
    const c = clients(conn);
    p = src.service === 'sqs'
      ? c.sqs(src.region).send(new CreateQueueCommand({ QueueName: src.name, ...(src.name.endsWith('.fifo') ? { Attributes: { FifoQueue: 'true' } } : {}) })).then(() => undefined)
      : c.kinesis(src.region).send(new CreateStreamCommand({ StreamName: src.name, ShardCount: 1 }))
        .then(() => waitStream(c.kinesis(src.region), src.name));
    p = p.catch((e) => {
      // 前の実行で残ったもの（同じエミュレータで手で作ったものを含む）はそのまま使う
      const se = serviceError(e);
      if (se && /AlreadyExists|ResourceInUse/.test(se.code)) return undefined;
      cache!.delete(arn);
      throw e;
    });
    cache.set(arn, p);
  }
  return p;
}

/** 名前を呼び出しごとに一意にする（キュー・ストリーム・テーブル）。ARN の末尾・名前そのもの・ポリシーの中の出現を置き換える。 */
export function uniqueNames(input: PipesApiInput, hex: string): PipesApiInput {
  const renames = input.prereqs.filter((p) => p.kind === 'queue' || p.kind === 'stream' || p.kind === 'table')
    .map((p) => [p.name, p.name.replace(/(\.fifo)?$/, `-${hex}$1`)] as const);
  if (!renames.length) return input;
  const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const fix = (s: string) => renames.reduce((acc, [from, to]) => acc.replace(new RegExp(`(^|:|/)${esc(from)}(?=$|"|/)`, 'g'), `$1${to}`), s);
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return fix(v);
    if (v instanceof Date) return v;
    if (Array.isArray(v)) return v.map(walk);
    if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]));
    return v;
  };
  return walk(input) as PipesApiInput;
}

function replaceTokens(v: unknown, tokens: Record<string, string>): unknown {
  if (typeof v === 'string') return Object.entries(tokens).reduce((s, [t, x]) => s.split(t).join(x), v);
  if (v instanceof Date) return v;
  if (Array.isArray(v)) return v.map((x) => replaceTokens(x, tokens));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, replaceTokens(x, tokens)]));
  return v;
}

const PERMISSION = /does not have permissions to call/;
const SOURCE_LOOKUP = /Error occurs while /;

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: PipesApiInput;
  try {
    input = uniqueNames(toApiInput(template), randomBytes(4).toString('hex'));
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  try {
    const tokens: Record<string, string> = {};
    const order: Prereq['kind'][] = ['key', 'queue', 'topic', 'stream', 'table', 'role'];
    const prereqs = [...input.prereqs].sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind));
    for (const p of prereqs) {
      try {
        if (p.kind === 'queue') {
          const r = await c.sqs(REGION).send(new CreateQueueCommand({ QueueName: p.name, Attributes: p.attributes as any }));
          cleanup.push(() => c.sqs(REGION).send(new DeleteQueueCommand({ QueueUrl: r.QueueUrl })));
        } else if (p.kind === 'topic') {
          const r = await c.sns.send(new CreateTopicCommand({ Name: p.name, Attributes: p.attributes }));
          cleanup.push(() => c.sns.send(new DeleteTopicCommand({ TopicArn: r.TopicArn })));
        } else if (p.kind === 'role') {
          await c.iam.send(new CreateRoleCommand({
            RoleName: p.name, AssumeRolePolicyDocument: p.assumeRolePolicyDocument, Path: p.path, Description: p.description,
          }));
          cleanup.push(() => c.iam.send(new DeleteRoleCommand({ RoleName: p.name })));
          for (const pol of p.policies ?? []) {
            const doc = String(replaceTokens(pol.document, tokens));
            await c.iam.send(new PutRolePolicyCommand({ RoleName: p.name, PolicyName: pol.name, PolicyDocument: doc }));
            cleanup.push(() => c.iam.send(new DeleteRolePolicyCommand({ RoleName: p.name, PolicyName: pol.name })));
          }
          for (const arn of p.managedPolicyArns ?? []) {
            await c.iam.send(new AttachRolePolicyCommand({ RoleName: p.name, PolicyArn: arn }));
            cleanup.push(() => c.iam.send(new DetachRolePolicyCommand({ RoleName: p.name, PolicyArn: arn })));
          }
        } else if (p.kind === 'stream') {
          const k = c.kinesis(REGION);
          await k.send(new CreateStreamCommand({ StreamName: p.name, ...(p.onDemand ? { StreamModeDetails: { StreamMode: 'ON_DEMAND' } } : { ShardCount: p.shardCount }) }));
          cleanup.push(() => k.send(new DeleteStreamCommand({ StreamName: p.name, EnforceConsumerDeletion: true })));
          await waitStream(k, p.name);
        } else if (p.kind === 'table') {
          const r = await c.ddb.send(new CreateTableCommand({ TableName: p.name, ...(p.table as any) }));
          cleanup.push(() => c.ddb.send(new DeleteTableCommand({ TableName: p.name })));
          const arn = r.TableDescription?.LatestStreamArn;
          if (arn) tokens[streamToken(p.logicalId)] = arn;
        } else {
          const k = await sharedKey(conn);
          tokens[KEY_ID_TOKEN] = k.id;
          tokens[KEY_ARN_TOKEN] = k.arn;
        }
      } catch (e) {
        return fail(`prerequisite ${p.logicalId}`, e);
      }
    }
    const pipes = input.pipes.map((x) => ({ ...x, input: replaceTokens(x.input, tokens) as Record<string, unknown> }));
    for (const x of pipes) {
      const unresolved = JSON.stringify(x.input).match(/\$\{cdkpf:[^}]+\}/);
      if (unresolved) return { outcome: 'inconclusive', stage: 'prerequisite', errorMessage: `${unresolved[0]} was not created` };
      const src = typeof x.input.Source === 'string' ? ensureAccountSource(conn, x.input.Source) : undefined;
      if (src) {
        try { await src; } catch (e) { return fail('account-state source', e); }
      }
    }
    for (const x of pipes) {
      const name = x.input.Name as string;
      try {
        await c.pipes.send(new CreatePipeCommand(x.input as any));
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`create_pipe ${x.logicalId}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
      }
      cleanup.push(async () => {
        await c.pipes.send(new DeletePipeCommand({ Name: name }));
        for (let i = 0; i < 80; i++) {
          try { await c.pipes.send(new DescribePipeCommand({ Name: name })); } catch { return; }
          await sleep(250);
        }
      });
      let got: any;
      for (let i = 0; i < 120; i++) {
        try {
          got = await c.pipes.send(new DescribePipeCommand({ Name: name }));
        } catch (e) {
          return fail('get', e);
        }
        if (got.CurrentState !== 'CREATING') break;
        await sleep(250);
      }
      if (got.CurrentState === 'CREATING') return { outcome: 'inconclusive', stage: 'wait', errorMessage: `${x.logicalId} still CREATING` };
      if (got.CurrentState === 'CREATE_FAILED') {
        const reason = String(got.StateReason ?? '');
        if (PERMISSION.test(reason)) continue;
        if (SOURCE_LOOKUP.test(reason)) return { outcome: 'inconclusive', stage: 'source-lookup', errorCode: 'CREATE_FAILED', errorMessage: reason };
        return { outcome: 'rejected', errorCode: 'CREATE_FAILED', errorMessage: reason };
      }
    }
    // 往復: DescribePipe が送った入力を同じ形で返すか（サービスの既定値は見ない）
    const mismatches: string[] = [];
    for (const x of pipes) {
      let got: any;
      try {
        got = await c.pipes.send(new DescribePipeCommand({ Name: x.input.Name as string }));
      } catch (e) {
        return fail('get', e);
      }
      mismatches.push(...subsetMismatches(canonical(x.input), canonical(got), `${x.logicalId}.`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象: P1、無ければ論理 ID 順で最初のパイプ。 */
export function targetPipe(template: any): string {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const ids = Object.keys(resources).filter((k) => resources[k]?.Type === PIPE).sort();
  if (!ids.length) throw new MapperError(`no ${PIPE} in the template`);
  return ids.includes('P1') ? 'P1' : ids[0];
}

export function propsOf(template: any): Record<string, any> {
  const p = template.Resources[targetPipe(template)].Properties;
  return isObj(p) ? p : {};
}

const PIPES_TRUST = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'pipes.amazonaws.com' }, Action: 'sts:AssumeRole' }] };

/** 変異体が使う補助リソース。参照されたときだけ足す。 */
export const HELPERS: Record<string, any> = {
  CdkpfRole: {
    Type: ROLE,
    Properties: {
      AssumeRolePolicyDocument: PIPES_TRUST,
      Policies: [{
        PolicyName: 'pipe',
        PolicyDocument: {
          Version: '2012-10-17',
          Statement: [{ Effect: 'Allow', Action: ['sqs:*', 'kinesis:*', 'dynamodb:*', 'sns:Publish', 'lambda:InvokeFunction', 'states:*', 'events:*', 'logs:*', 's3:*', 'firehose:*', 'kms:*'], Resource: '*' }],
        },
      }],
    },
  },
  CdkpfQueue: { Type: QUEUE, Properties: {} },
  CdkpfFifoQueue: { Type: QUEUE, Properties: { FifoQueue: true } },
  CdkpfStream: { Type: STREAM, Properties: { ShardCount: 1 } },
  CdkpfTable: {
    Type: TABLE,
    Properties: {
      KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
      AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }],
      BillingMode: 'PAY_PER_REQUEST',
      StreamSpecification: { StreamViewType: 'NEW_AND_OLD_IMAGES' },
    },
  },
  CdkpfTopic: { Type: TOPIC, Properties: {} },
  CdkpfFifoTopic: { Type: TOPIC, Properties: { FifoTopic: true } },
  CdkpfKey: { Type: KEY, Properties: {} },
};

/** 対象パイプの Properties を props にしたテンプレート。props が参照する補助を足し、使われなくなった補助は消す。 */
export function withProps(template: any, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[targetPipe(template)].Properties = clone(props);
  const text = JSON.stringify(Object.fromEntries(Object.entries(t.Resources).filter(([k]) => !(k in HELPERS))));
  for (const [h, def] of Object.entries(HELPERS)) {
    const used = text.includes(`"${h}"`) || text.includes(`\${${h}`);
    if (used && !t.Resources[h]) t.Resources[h] = clone(def);
    if (!used && t.Resources[h]) delete t.Resources[h];
  }
  return t;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Path = (string | number)[];
type Gen = Iterable<readonly [string, Props]>;

const sub = (s: string) => ({ 'Fn::Sub': s });
const ROLE_ARN = { 'Fn::GetAtt': ['CdkpfRole', 'Arn'] };
const SRC = {
  sqs: { 'Fn::GetAtt': ['CdkpfQueue', 'Arn'] },
  sqsFifo: { 'Fn::GetAtt': ['CdkpfFifoQueue', 'Arn'] },
  kinesis: { 'Fn::GetAtt': ['CdkpfStream', 'Arn'] },
  dynamodb: { 'Fn::GetAtt': ['CdkpfTable', 'StreamArn'] },
  mq: sub('arn:aws:mq:us-east-1:${AWS::AccountId}:broker:b:b-00000000-0000-0000-0000-000000000000'),
  msk: sub('arn:aws:kafka:us-east-1:${AWS::AccountId}:cluster/c/00000000-0000-0000-0000-000000000000-1'),
  smk: 'smk://broker.example.com:9092',
};
const TGT: Record<string, unknown> = {
  sqs: { 'Fn::GetAtt': ['CdkpfQueue', 'Arn'] },
  sqsFifo: { 'Fn::GetAtt': ['CdkpfFifoQueue', 'Arn'] },
  sns: { Ref: 'CdkpfTopic' },
  snsFifo: { Ref: 'CdkpfFifoTopic' },
  lambda: sub('arn:aws:lambda:us-east-1:${AWS::AccountId}:function:F'),
  sfn: sub('arn:aws:states:us-east-1:${AWS::AccountId}:stateMachine:S'),
  kinesis: { 'Fn::GetAtt': ['CdkpfStream', 'Arn'] },
  bus: sub('arn:aws:events:us-east-1:${AWS::AccountId}:event-bus/default'),
  apiDestination: sub('arn:aws:events:us-east-1:${AWS::AccountId}:api-destination/d/00000000-0000-0000-0000-000000000000'),
  apigw: sub('arn:aws:execute-api:us-east-1:${AWS::AccountId}:abc123/prod/GET/x'),
  logs: sub('arn:aws:logs:us-east-1:${AWS::AccountId}:log-group:/cdkpf/pipes'),
  batch: sub('arn:aws:batch:us-east-1:${AWS::AccountId}:job-queue/JQ'),
  ecs: sub('arn:aws:ecs:us-east-1:${AWS::AccountId}:cluster/C'),
  redshift: sub('arn:aws:redshift:us-east-1:${AWS::AccountId}:cluster:c1'),
  sagemaker: sub('arn:aws:sagemaker:us-east-1:${AWS::AccountId}:pipeline/p'),
  firehose: sub('arn:aws:firehose:us-east-1:${AWS::AccountId}:deliverystream/d'),
  timestream: sub('arn:aws:timestream:us-east-1:${AWS::AccountId}:database/db/table/t'),
  lambdaWest: sub('arn:aws:lambda:us-west-2:${AWS::AccountId}:function:F'),
  sqsOtherAccount: 'arn:aws:sqs:us-east-1:111111111111:q',
  notArn: 'not-an-arn',
};
const TARGET_BLOCKS: Record<string, unknown> = {
  SqsQueueParameters: { MessageGroupId: 'g' },
  LambdaFunctionParameters: { InvocationType: 'FIRE_AND_FORGET' },
  StepFunctionStateMachineParameters: { InvocationType: 'FIRE_AND_FORGET' },
  KinesisStreamParameters: { PartitionKey: 'k' },
  EcsTaskParameters: { TaskDefinitionArn: sub('arn:aws:ecs:us-east-1:${AWS::AccountId}:task-definition/T:1') },
  BatchJobParameters: { JobDefinition: 'jd', JobName: 'jn' },
  HttpParameters: { HeaderParameters: { h: 'v' } },
  RedshiftDataParameters: { Database: 'db', Sqls: ['select 1'] },
  SageMakerPipelineParameters: { PipelineParameterList: [{ Name: 'n', Value: 'v' }] },
  EventBridgeEventBusParameters: { DetailType: 'd', Source: 's' },
  CloudWatchLogsParameters: { LogStreamName: 's' },
  TimestreamParameters: { TimeValue: '$.data.time', VersionValue: '1', DimensionMappings: [{ DimensionValue: '$.data.d', DimensionValueType: 'VARCHAR', DimensionName: 'd' }] },
};
const SOURCE_BLOCKS: Record<string, unknown> = {
  SqsQueueParameters: { BatchSize: 10 },
  KinesisStreamParameters: { StartingPosition: 'LATEST' },
  DynamoDBStreamParameters: { StartingPosition: 'LATEST' },
  ActiveMQBrokerParameters: { QueueName: 'q', Credentials: { BasicAuth: sub('arn:aws:secretsmanager:us-east-1:${AWS::AccountId}:secret:s-AbCdEf') } },
  RabbitMQBrokerParameters: { QueueName: 'q', Credentials: { BasicAuth: sub('arn:aws:secretsmanager:us-east-1:${AWS::AccountId}:secret:s-AbCdEf') } },
  ManagedStreamingKafkaParameters: { TopicName: 't' },
  SelfManagedKafkaParameters: { TopicName: 't' },
};
/** ソースの種類 -> 合う SourceParameters のブロック名。 */
const SOURCE_BLOCK_OF: Record<string, string | undefined> = {
  sqs: 'SqsQueueParameters',
  sqsFifo: 'SqsQueueParameters',
  kinesis: 'KinesisStreamParameters',
  dynamodb: 'DynamoDBStreamParameters',
  mq: 'ActiveMQBrokerParameters',
  msk: 'ManagedStreamingKafkaParameters',
  smk: 'SelfManagedKafkaParameters',
};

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
function setAt(base: Props, at: Path, value: unknown): Props {
  const w = clone(base);
  let o: any = w;
  for (let i = 0; i < at.length - 1; i++) {
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
    o = o[at[i]];
  }
  o[at[at.length - 1]] = clone(value);
  return w;
}
function deleteAt(base: Props, at: Path): Props {
  const w = clone(base);
  const parent = getAt(w, at.slice(0, -1));
  const k = at[at.length - 1];
  if (Array.isArray(parent) && typeof k === 'number') parent.splice(k, 1);
  else if (isObj(parent)) delete parent[k as string];
  return w;
}

/** 葉の値の代表（キー名ごと）。 */
const ENUMS: Record<string, unknown[]> = {
  StartingPosition: ['LATEST', 'TRIM_HORIZON', 'AT_TIMESTAMP', 'latest', 'EARLIEST'],
  OnPartialBatchItemFailure: ['AUTOMATIC_BISECT', 'NONE'],
  InvocationType: ['FIRE_AND_FORGET', 'REQUEST_RESPONSE', 'EVENT'],
  DesiredState: ['RUNNING', 'STOPPED', 'running', 'PAUSED'],
  Level: ['OFF', 'ERROR', 'INFO', 'TRACE', 'DEBUG'],
  OutputFormat: ['json', 'plain', 'w3c', 'JSON'],
  LaunchType: ['EC2', 'FARGATE', 'EXTERNAL'],
};
const NUMBERS: Record<string, number[]> = {
  BatchSize: [0, 1, 10, 11, 100, 101, 1000, 10000, 10001],
  MaximumBatchingWindowInSeconds: [-1, 0, 300, 301],
  MaximumRecordAgeInSeconds: [-2, -1, 0, 59, 60, 604800, 604801],
  MaximumRetryAttempts: [-2, -1, 0, 10000, 10001],
  ParallelizationFactor: [0, 1, 10, 11],
};
function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, 1])].filter((x) => x !== v);
}

function* gOmission(base: Props): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}
function* gValues(base: Props): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    const nums = NUMBERS[key];
    if (nums) for (const n of nums) if (n !== v) yield ['number', setAt(base, at, n)];
    if (!nums && typeof v === 'number') for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
  }
}
function* gDuplicates(base: Props): Gen {
  for (const [at, v] of nodes(base)) if (Array.isArray(v) && v.length) yield ['duplication', setAt(base, at, [...v, v[0]])];
}
function* gFromFail(base: Props, fail: Props): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at, v] of nodes(fail)) if (intrinsic(v) && JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

/** Name / Description / DesiredState / Tags / KmsKeyIdentifier。 */
function* gPipe(base: Props): Gen {
  for (const n of ['a'.repeat(64), 'a'.repeat(65), 'a.b-c_d', 'a b', 'a/b', '', 'テスト']) yield ['name', { ...clone(base), Name: n }];
  for (const d of ['', 'a'.repeat(512), 'a'.repeat(513), 'a\nb', 'テスト']) yield ['description', { ...clone(base), Description: d }];
  for (const s of ['RUNNING', 'STOPPED', 'running', '']) yield ['desired-state', { ...clone(base), DesiredState: s }];
  for (const t of [{ k: 'v' }, { 'aws:k': 'v' }, { ['k'.repeat(129)]: 'v' }, { k: 'v'.repeat(257) }, Object.fromEntries(Array.from({ length: 51 }, (_, i) => [`k${i}`, 'v']))]) {
    yield ['tags', { ...clone(base), Tags: t }];
  }
  for (const k of [{ Ref: 'CdkpfKey' }, { 'Fn::GetAtt': ['CdkpfKey', 'Arn'] }, 'alias/aws/events', '']) yield ['kms', { ...clone(base), KmsKeyIdentifier: k }];
  for (const r of [ROLE_ARN, 'not-an-arn', 'arn:aws:iam::111111111111:role/x', sub('arn:aws:iam::${AWS::AccountId}:role/service-role/x')]) yield ['role', { ...clone(base), RoleArn: r }];
}

/** ソースの種類 × SourceParameters のブロック（合う・合わない・無い）。 */
function* gSources(base: Props): Gen {
  const b: Props = { ...clone(base), RoleArn: ROLE_ARN };
  delete b.SourceParameters;
  for (const [kind, src] of Object.entries(SRC)) {
    yield [`source-${kind}`, { ...clone(b), Source: clone(src) }];
    for (const [blk, v] of Object.entries(SOURCE_BLOCKS)) yield [`source-${kind}-param`, { ...clone(b), Source: clone(src), SourceParameters: { [blk]: clone(v) } }];
  }
  for (const s of [sub('arn:aws:sqs:us-west-2:${AWS::AccountId}:Q'), 'arn:aws:sqs:us-east-1:111111111111:q', sub('arn:aws:sns:us-east-1:${AWS::AccountId}:T'), 'not-an-arn', '']) {
    yield ['source-arn', { ...clone(b), Source: s }];
  }
}

/** ソースのパラメータの値（種類ごとの代表）。 */
function* gSourceValues(base: Props): Gen {
  const b: Props = { ...clone(base), RoleArn: ROLE_ARN };
  const dlq = [{ Arn: SRC.sqs }, { Arn: TGT.sns }, { Arn: SRC.sqsFifo }, { Arn: sub('arn:aws:sqs:us-west-2:${AWS::AccountId}:dlq') }, { Arn: 'not-an-arn' }, {}];
  const stream = (kind: 'kinesis' | 'dynamodb', extra: Props) => {
    const blk = SOURCE_BLOCK_OF[kind]!;
    return { ...clone(b), Source: clone(SRC[kind]), SourceParameters: { [blk]: { StartingPosition: 'LATEST', ...clone(extra) } } };
  };
  for (const kind of ['kinesis', 'dynamodb'] as const) {
    for (const [k, ns] of Object.entries(NUMBERS)) for (const n of ns) yield [`stream-${k}`, stream(kind, { [k]: n })];
    for (const d of dlq) yield ['stream-dlq', stream(kind, { DeadLetterConfig: d })];
    for (const s of ENUMS.StartingPosition) yield ['stream-starting-position', stream(kind, { StartingPosition: s })];
    for (const o of ENUMS.OnPartialBatchItemFailure) yield ['stream-partial', stream(kind, { OnPartialBatchItemFailure: o })];
  }
  yield ['stream-timestamp', stream('kinesis', { StartingPosition: 'AT_TIMESTAMP', StartingPositionTimestamp: '2026-01-01T00:00:00Z' })];
  yield ['stream-timestamp', stream('kinesis', { StartingPositionTimestamp: '2026-01-01T00:00:00Z' })];
  yield ['stream-timestamp', stream('kinesis', { StartingPosition: 'AT_TIMESTAMP' })];
  const sqs = (src: unknown, extra: Props) => ({ ...clone(b), Source: clone(src), SourceParameters: { SqsQueueParameters: clone(extra) } });
  for (const n of NUMBERS.BatchSize) yield ['sqs-batch', sqs(SRC.sqs, { BatchSize: n })];
  for (const n of NUMBERS.BatchSize) yield ['sqs-batch', sqs(SRC.sqsFifo, { BatchSize: n })];
  for (const n of NUMBERS.MaximumBatchingWindowInSeconds) yield ['sqs-window', sqs(SRC.sqs, { MaximumBatchingWindowInSeconds: n })];
  yield ['sqs-window', sqs(SRC.sqs, { BatchSize: 11, MaximumBatchingWindowInSeconds: 0 })];
  yield ['sqs-window', sqs(SRC.sqs, { BatchSize: 11, MaximumBatchingWindowInSeconds: 1 })];
  yield ['sqs-window', sqs(SRC.sqsFifo, { BatchSize: 11, MaximumBatchingWindowInSeconds: 1 })];
}

/** バッチサイズ × ターゲットの種類（pf-pipes-batch-size-target-limit の表）。 */
function* gBatchTargets(base: Props): Gen {
  const b: Props = { ...clone(base), RoleArn: ROLE_ARN };
  for (const t of ['sqs', 'sqsFifo', 'sns', 'lambda', 'sfn', 'kinesis', 'bus', 'apiDestination', 'logs', 'firehose']) {
    for (const n of [10, 11, 100, 101, 10000]) {
      yield [`batch-target-${t}`, { ...clone(b), Source: clone(SRC.kinesis), Target: clone(TGT[t]), SourceParameters: { KinesisStreamParameters: { StartingPosition: 'LATEST', BatchSize: n } } }];
    }
    yield [`batch-target-${t}`, { ...clone(b), Source: clone(SRC.sqs), Target: clone(TGT[t]), SourceParameters: { SqsQueueParameters: { BatchSize: 11, MaximumBatchingWindowInSeconds: 1 } } }];
  }
}

/** ターゲットの種類 × TargetParameters のブロック。 */
function* gTargets(base: Props): Gen {
  const b: Props = { ...clone(base), RoleArn: ROLE_ARN };
  delete b.TargetParameters;
  for (const [kind, t] of Object.entries(TGT)) {
    yield [`target-${kind}`, { ...clone(b), Target: clone(t) }];
    if (kind === 'sqsOtherAccount' || kind === 'notArn' || kind === 'lambdaWest') continue;
    for (const [blk, v] of Object.entries(TARGET_BLOCKS)) yield [`target-${kind}-param`, { ...clone(b), Target: clone(t), TargetParameters: { [blk]: clone(v) } }];
  }
  const tp = (t: string, p: Props) => ({ ...clone(b), Target: clone(TGT[t]), TargetParameters: clone(p) });
  for (const p of [{ MessageGroupId: 'g' }, { MessageGroupId: 'g', MessageDeduplicationId: 'd' }, { MessageDeduplicationId: 'd' }, {}, { MessageGroupId: '' }]) {
    yield ['target-sqs', tp('sqs', { SqsQueueParameters: p })];
    yield ['target-sqs', tp('sqsFifo', { SqsQueueParameters: p })];
  }
  yield ['target-sqs', tp('sqsFifo', {})];
  for (const i of ['FIRE_AND_FORGET', 'REQUEST_RESPONSE', 'EVENT', '']) {
    yield ['target-lambda', tp('lambda', { LambdaFunctionParameters: { InvocationType: i } })];
    yield ['target-sfn', tp('sfn', { StepFunctionStateMachineParameters: { InvocationType: i } })];
  }
  for (const k of ['k', '', '$.data', 'k'.repeat(256), 'k'.repeat(257)]) yield ['target-kinesis', tp('kinesis', { KinesisStreamParameters: { PartitionKey: k } })];
  yield ['target-kinesis', tp('kinesis', {})];
  for (const e of [{ DetailType: 'd', Source: 's' }, { Source: 'aws.x' }, { Resources: ['r'] }, { EndpointId: 'abc.veo' }, { Time: '$.data.time' }, { DetailType: 'd'.repeat(129) }]) {
    yield ['target-bus', tp('bus', { EventBridgeEventBusParameters: e })];
  }
  for (const l of [{ LogStreamName: 's' }, { Timestamp: '$.data.t' }, { LogStreamName: '' }]) yield ['target-logs', tp('logs', { CloudWatchLogsParameters: l })];
  for (const r of [{ Database: 'db', Sqls: ['select 1'] }, { Database: 'db', Sqls: [] }, { Database: 'db', Sqls: Array.from({ length: 41 }, () => 'select 1') }, { Sqls: ['select 1'] }, { Database: 'db', Sqls: ['select 1'], DbUser: 'u', SecretManagerArn: sub('arn:aws:secretsmanager:us-east-1:${AWS::AccountId}:secret:s-AbCdEf') }]) {
    yield ['target-redshift', tp('redshift', { RedshiftDataParameters: r })];
  }
  const batch = (x: Props) => tp('batch', { BatchJobParameters: { JobDefinition: 'jd', JobName: 'jn', ...x } });
  for (const x of [{}, { ArrayProperties: { Size: 1 } }, { ArrayProperties: { Size: 2 } }, { ArrayProperties: { Size: 10001 } }, { RetryStrategy: { Attempts: 11 } }, { RetryStrategy: { Attempts: 0 } }, { JobName: '' }, { JobName: 'a'.repeat(129) }, { DependsOn: Array.from({ length: 21 }, (_, i) => ({ JobId: `j${i}` })) }]) {
    yield ['target-batch', batch(x)];
  }
  const ecs = (x: Props) => tp('ecs', { EcsTaskParameters: { TaskDefinitionArn: (TARGET_BLOCKS.EcsTaskParameters as any).TaskDefinitionArn, ...x } });
  for (const x of [
    {}, { TaskCount: 0 }, { TaskCount: 10 }, { TaskCount: 11 }, { LaunchType: 'FARGATE' },
    { LaunchType: 'FARGATE', NetworkConfiguration: { AwsvpcConfiguration: { Subnets: ['subnet-0123456789abcdef0'] } } },
    { LaunchType: 'FARGATE', NetworkConfiguration: { AwsvpcConfiguration: { Subnets: Array.from({ length: 17 }, (_, i) => `subnet-${String(i).padStart(17, '0')}`) } } },
    { LaunchType: 'FARGATE', NetworkConfiguration: { AwsvpcConfiguration: { Subnets: ['subnet-0123456789abcdef0'], AssignPublicIp: 'ENABLED' } } },
    { LaunchType: 'EC2', NetworkConfiguration: { AwsvpcConfiguration: { Subnets: ['subnet-0123456789abcdef0'], AssignPublicIp: 'ENABLED' } } },
    { CapacityProviderStrategy: [{ CapacityProvider: 'FARGATE', Weight: 1 }] }, { CapacityProviderStrategy: [{ CapacityProvider: 'FARGATE', Weight: 1 }], LaunchType: 'FARGATE' },
    { CapacityProviderStrategy: Array.from({ length: 7 }, (_, i) => ({ CapacityProvider: `cp${i}` })) },
    { PlacementConstraints: Array.from({ length: 11 }, () => ({ Type: 'distinctInstance' })) }, { PlacementStrategy: Array.from({ length: 6 }, () => ({ Type: 'random' })) },
    { PlacementConstraints: [{ Type: 'memberOf' }] }, { PlacementStrategy: [{ Type: 'spread' }] }, { PropagateTags: 'TASK_DEFINITION' }, { PropagateTags: 'SERVICE' },
    { ReferenceId: 'a'.repeat(1025) }, { Group: 'a'.repeat(256) }, { Tags: [{ Key: 'k', Value: 'v' }] },
    { Overrides: { Cpu: '256', Memory: '512', EphemeralStorage: { SizeInGiB: 20 } } }, { Overrides: { EphemeralStorage: { SizeInGiB: 201 } } },
    { Overrides: { ContainerOverrides: [{ Name: 'c', Environment: [{ Name: 'k', Value: 'v' }], ResourceRequirements: [{ Type: 'GPU', Value: '1' }] }] } },
  ]) yield ['target-ecs', ecs(x)];
  const http = (t: string, h: Props) => tp(t, { HttpParameters: h });
  for (const t of ['apiDestination', 'apigw']) {
    for (const h of [{ PathParameterValues: ['a'] }, { PathParameterValues: ['a', 'b'] }, { HeaderParameters: { 'a b': 'v' } }, { QueryStringParameters: { q: 'v' } }, {}]) yield ['target-http', http(t, h)];
  }
  const ts = (x: Props) => tp('timestream', { TimestreamParameters: { ...clone(TARGET_BLOCKS.TimestreamParameters as Props), ...x } });
  for (const x of [
    {}, { EpochTimeUnit: 'SECONDS' }, { TimeFieldType: 'TIMESTAMP_FORMAT' }, { TimeFieldType: 'TIMESTAMP_FORMAT', TimestampFormat: 'yyyy-MM-dd' },
    { SingleMeasureMappings: [{ MeasureValue: '$.data.v', MeasureValueType: 'DOUBLE', MeasureName: 'm' }] },
    { MultiMeasureMappings: [{ MultiMeasureName: 'mm', MultiMeasureAttributeMappings: [{ MeasureValue: '$.data.v', MeasureValueType: 'DOUBLE', MultiMeasureAttributeName: 'a' }] }] },
    { DimensionMappings: [] }, { VersionValue: '' },
  ]) yield ['target-timestream', ts(x)];
  for (const p of [[], [{ Name: 'a b', Value: 'v' }], Array.from({ length: 201 }, (_, i) => ({ Name: `n${i}`, Value: 'v' }))]) {
    yield ['target-sagemaker', tp('sagemaker', { SageMakerPipelineParameters: { PipelineParameterList: p } })];
  }
}

/** エンリッチメントの種類と EnrichmentParameters。 */
function* gEnrichment(base: Props): Gen {
  const b: Props = { ...clone(base), RoleArn: ROLE_ARN };
  for (const e of ['lambda', 'sfn', 'apigw', 'apiDestination', 'sqs', 'sns', 'kinesis', 'bus', 'logs', 'lambdaWest', 'notArn']) {
    yield [`enrichment-${e}`, { ...clone(b), Enrichment: clone(TGT[e]) }];
  }
  for (const p of [{ InputTemplate: '{"a": <$.body>}' }, { InputTemplate: '' }, { HttpParameters: { HeaderParameters: { h: 'v' } } }, { InputTemplate: 'x'.repeat(8193) }]) {
    yield ['enrichment-params', { ...clone(b), Enrichment: clone(TGT.lambda), EnrichmentParameters: p }];
    yield ['enrichment-params', { ...clone(b), EnrichmentParameters: p }];
  }
}

/** FilterCriteria（イベントパターンは EventBridge ルールのファミリーと同じ表）。 */
function* gFilters(base: Props): Gen {
  const src = isObj(base.SourceParameters) ? base.SourceParameters : {};
  const withFilters = (filters: unknown): Props => ({
    ...clone(base), SourceParameters: { ...clone(src), FilterCriteria: { Filters: clone(filters) } },
  });
  const asPattern = (p: unknown) => (typeof p === 'string' ? p : JSON.stringify(p));
  for (const p of PATTERNS) yield ['filter', withFilters([{ Pattern: asPattern(p) }])];
  for (const m of MATCHERS) yield ['filter-matcher', withFilters([{ Pattern: JSON.stringify({ body: { x: [m] } }) }])];
  for (const s of PATTERN_STRINGS) yield ['filter-string', withFilters([{ Pattern: s }])];
  for (const p of ['{"body":{"i":1}}', '{"body":{"i":[1]}}', '{"data":{"i":["a"]}}', '{"body":"a"}', '{"body":{"a":{"b":{"c":1}}}}', '{"body":{"a":{"b":{"c":{"d":1}}}}}']) {
    yield ['filter-scalar', withFilters([{ Pattern: p }])];
  }
  for (const n of [0, 1, 5, 6]) yield ['filter-count', withFilters(Array.from({ length: n }, (_, i) => ({ Pattern: JSON.stringify({ body: { x: [`v${i}`] } }) })))];
  yield ['filter-count', withFilters([{}])];
  yield ['filter-count', { ...clone(base), SourceParameters: { ...clone(src), FilterCriteria: {} } }];
}

/** InputTemplate（ターゲット）。 */
function* gInputTemplate(base: Props): Gen {
  const tp0 = isObj(base.TargetParameters) ? clone(base.TargetParameters) : {};
  const tpl = (t: string): Props => ({ ...clone(base), TargetParameters: { ...clone(tp0), InputTemplate: t } });
  for (const v of ['pipe-arn', 'pipe-name', 'source-arn', 'enrichment-arn', 'target-arn', 'event.ingestion-time', 'event', 'event.json', 'bogus', 'pipe-arn ']) {
    yield ['input-template-var', tpl(`{"v": <aws.pipes.${v}>}`)];
    yield ['input-template-var', tpl(`{"v": "<aws.pipes.${v}>"}`)];
  }
  for (const t of [
    '{"v": <aws.events.rule-name>}', '{"v": <$.body>}', '{"v": "<$.body.x>"}', '{"v": <$.body..x>}', '{"v": <body>}', '{"v": <>}', '{"v": <$.body}',
    '', 'plain text', '"<$.body>"', '{"a": 1}', '{"a": }', '<aws.pipes.event.json>', '"x"', 'x'.repeat(8192), 'x'.repeat(8193),
  ]) yield ['input-template', tpl(t)];
}

/** LogConfiguration。 */
function* gLogs(base: Props): Gen {
  const cw = { LogGroupArn: sub('arn:aws:logs:us-east-1:${AWS::AccountId}:log-group:/cdkpf/pipes') };
  const s3 = (f: string) => ({ BucketName: 'cdkpf-none', BucketOwner: { Ref: 'AWS::AccountId' }, OutputFormat: f });
  const fh = { DeliveryStreamArn: sub('arn:aws:firehose:us-east-1:${AWS::AccountId}:deliverystream/d') };
  const lc = (l: Props) => ({ ...clone(base), LogConfiguration: clone(l) });
  for (const level of ENUMS.Level) {
    yield ['logs', lc({ Level: level })];
    yield ['logs', lc({ Level: level, CloudwatchLogsLogDestination: cw })];
  }
  for (const f of ENUMS.OutputFormat) yield ['logs-s3', lc({ Level: 'INFO', S3LogDestination: s3(f as string) })];
  yield ['logs-s3', lc({ Level: 'INFO', S3LogDestination: { BucketName: 'cdkpf-none', BucketOwner: { Ref: 'AWS::AccountId' } } })];
  yield ['logs-s3', lc({ Level: 'INFO', S3LogDestination: { ...s3('json'), Prefix: 'p/' } })];
  yield ['logs-s3', lc({ Level: 'INFO', S3LogDestination: { BucketName: 'cdkpf-none' } })];
  yield ['logs-s3', lc({ Level: 'INFO', S3LogDestination: { ...s3('json'), BucketOwner: '111111111111' } })];
  yield ['logs-firehose', lc({ Level: 'INFO', FirehoseLogDestination: fh })];
  yield ['logs-firehose', lc({ Level: 'INFO', FirehoseLogDestination: {} })];
  yield ['logs-multi', lc({ Level: 'INFO', CloudwatchLogsLogDestination: cw, S3LogDestination: s3('json'), FirehoseLogDestination: fh })];
  for (const x of [['ALL'], [], ['all'], ['ALL', 'ALL']]) yield ['logs-include', lc({ Level: 'INFO', CloudwatchLogsLogDestination: cw, IncludeExecutionData: x })];
  yield ['logs', lc({ CloudwatchLogsLogDestination: cw })];
  yield ['logs', lc({ Level: 'OFF', S3LogDestination: s3('w3c') })];
  yield ['logs', lc({ Level: 'INFO', CloudwatchLogsLogDestination: { LogGroupArn: 'not-an-arn' } })];
  yield ['logs', lc({ Level: 'INFO', CloudwatchLogsLogDestination: { LogGroupArn: sub('arn:aws:logs:us-west-2:${AWS::AccountId}:log-group:/x') } })];
}

const GENERIC = [gOmission, gValues, gDuplicates, gPipe];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-pipes-';

export const pipes: ApiFamily = {
  name: 'pipes',
  resourceTypes: [PIPE, QUEUE, TOPIC, ROLE, STREAM, TABLE, KEY, ...Object.keys(STAND_INS)],
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical,
  call,
  *mutants(ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const base = clone(propsOf(pass));
    const aspect = ruleId.slice(P.length);
    if (fail?.Resources) {
      let failProps: Props | undefined;
      try { failProps = propsOf(fail); } catch { failProps = undefined; }
      if (failProps) for (const [k, p] of gFromFail(base, failProps)) yield [k, withProps(pass, p)];
    }
    const gens: ((b: Props) => Gen)[] = [...GENERIC];
    if (aspect.startsWith('source-') || aspect.startsWith('batch-') || aspect === 'cross-region') gens.push(gSources, gSourceValues);
    if (aspect.startsWith('batch-')) gens.push(gBatchTargets);
    if (aspect.startsWith('target-') || aspect === 'cross-region') gens.push(gTargets);
    if (aspect.startsWith('enrichment') || aspect === 'cross-region') gens.push(gEnrichment);
    if (aspect.startsWith('filter')) gens.push(gFilters);
    if (aspect.startsWith('input-template')) gens.push(gInputTemplate);
    if (aspect.startsWith('log-')) gens.push(gLogs);
    for (const g of gens) for (const [k, p] of g(base)) yield [k, withProps(pass, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const props = propsOf(template);
    for (const [at] of nodes(props)) {
      if (at.length === 1 && ['RoleArn', 'Source', 'Target'].includes(String(at[0]))) continue;
      yield [`remove ${at.join('.')}`, withProps(template, deleteAt(props, at))];
    }
    const target = targetPipe(template);
    const text = JSON.stringify(template.Resources[target]);
    const all = JSON.stringify(template.Resources);
    for (const id of Object.keys(template.Resources)) {
      if (id === target || text.includes(`"${id}"`) || text.includes(`\${${id}`)) continue;
      if (all.split(`"${id}"`).length > 2) continue; // ほかのリソースが参照している
      const t = clone(template);
      delete t.Resources[id];
      yield [`remove resource ${id}`, t];
    }
  },
  focus: (template) => propsOf(template),
};
