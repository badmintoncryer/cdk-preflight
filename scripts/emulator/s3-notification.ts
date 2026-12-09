/**
 * emulator-sweep の S3 通知ファミリー（AWS::S3::Bucket の NotificationConfiguration -> PutBucketNotificationConfiguration）。
 *
 * S3 は Put のときに通知先を検証する（通知先が存在し、そのポリシーが s3.amazonaws.com に送信を許しているか、
 * FIFO でないか、ARN の形、バケットと同じリージョンか）。だから API 入力の形だけでなく、通知先そのものを
 * エミュレータの中に作る: SQS キュー（FIFO を含む）、SNS トピック（FIFO を含む）、Lambda 関数（実行ロールごと）、
 * それぞれのリソースポリシー（QueuePolicy / TopicPolicy / Lambda::Permission）。CloudFormation のデプロイはしない。
 *
 * マッパーの出力（toApiInput）は 2 つに分かれる:
 *   NotificationConfiguration  API の入力そのもの。ただし通知先 ARN は `{{dest:<n>}}` の置き場所で、call() が
 *                              エミュレータに作った実物の ARN に差し替える。
 *   Destinations               n 番目の通知先が何か（種類、FIFO か、リージョン、名前、ポリシー）。テンプレートの
 *                              意味をそのまま持つので、正規化（重複排除）と疑いの読み手にはこちらが効く。
 *
 * テンプレートが通知先をどう書いているかで扱いを分ける:
 *   Ref / Fn::GetAtt でテンプレート内のリソース  そのリソースのプロパティ（FifoQueue / FifoTopic / 名前）で作り、
 *                                               テンプレート内のポリシーリソースが付いていればそれだけを付ける
 *                                               （無ければ付けない: S3 の検証で落ちるのが本物の AWS と同じ）。
 *   リテラルの ARN（デプロイ先アカウント）       「そこにすでに在る、S3 に送信を許した通知先」を意味すると読む。
 *                                               ARN のリージョンと名前（.fifo を含む）のまま作り、S3 を許すポリシーを付ける。
 *                                               fail テンプレートの意味（FIFO の通知先、別リージョンの通知先）は
 *                                               この読みで初めて「その一点だけが違う入力」になる。
 *   別アカウントの ARN、Fn::Sub / Fn::Join など   MapperError（単一アカウントのエミュレータでは表せない、または
 *                                               黙って解釈すると送っていない入力を「受理した」ことになる）。
 * アカウント ID 123456789012（sweep の preflight が注入するデプロイ先）はエミュレータのアカウントに置き換える。
 */
import { randomBytes } from 'crypto';
import * as zlib from 'zlib';
// scripts/ は開発時だけ走る（SDK クライアントは devDependency）
/* eslint-disable import/no-extraneous-dependencies */
import { CreateRoleCommand, IAMClient } from '@aws-sdk/client-iam';
import { AddPermissionCommand, CreateFunctionCommand, DeleteFunctionCommand, LambdaClient } from '@aws-sdk/client-lambda';
import {
  CreateBucketCommand, DeleteBucketCommand, Event as S3Event, GetBucketNotificationConfigurationCommand,
  PutBucketNotificationConfigurationCommand, S3Client,
} from '@aws-sdk/client-s3';
import { CreateTopicCommand, DeleteTopicCommand, SetTopicAttributesCommand, SNSClient } from '@aws-sdk/client-sns';
import { CreateQueueCommand, DeleteQueueCommand, SetQueueAttributesCommand, SQSClient } from '@aws-sdk/client-sqs';
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
/* eslint-enable import/no-extraneous-dependencies */
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

/** sweep の preflight が deploy_account として注入するアカウント（scripts/emulator-sweep.ts の ACCOUNT と同じ）。 */
export const TEMPLATE_ACCOUNT = '123456789012';
/** テンプレートのリソースが作られるリージョン（sweep の REGION と同じ。call() では conn.region を使う）。 */
export const TEMPLATE_REGION = 'us-east-1';

// ---------------------------------------------------------------- mapper

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean literal: ${JSON.stringify(v)}`);
}

export type DestKind = 'queue' | 'topic' | 'function';

/** 通知先の種類ごとの名前（CloudFormation の設定リスト名、その中の通知先キー、API のリスト名と ARN キー）。 */
export const KINDS: Record<DestKind, { cfnList: string; cfnKey: string; apiList: string; apiKey: string; type: string; service: string }> = {
  queue: { cfnList: 'QueueConfigurations', cfnKey: 'Queue', apiList: 'QueueConfigurations', apiKey: 'QueueArn', type: 'AWS::SQS::Queue', service: 'sqs' },
  topic: { cfnList: 'TopicConfigurations', cfnKey: 'Topic', apiList: 'TopicConfigurations', apiKey: 'TopicArn', type: 'AWS::SNS::Topic', service: 'sns' },
  function: {
    cfnList: 'LambdaConfigurations', cfnKey: 'Function', apiList: 'LambdaFunctionConfigurations', apiKey: 'LambdaFunctionArn',
    type: 'AWS::Lambda::Function', service: 'lambda',
  },
};
const KIND_ORDER: DestKind[] = ['queue', 'topic', 'function'];

/** ポリシー文書中の置き場所。call() が実物に差し替える。 */
const ACCOUNT_TOKEN = '{{account}}';
const BUCKET_ARN_TOKEN = '{{bucket-arn}}';
const BUCKET_NAME_TOKEN = '{{bucket-name}}';
const REGION_TOKEN = '{{region}}';
const destToken = (i: number) => `{{dest:${i}}}`;

export interface Destination {
  readonly kind: DestKind;
  /** `resource:<logical id>` か `literal`。 */
  readonly origin: string;
  /** リテラル ARN の名前部分、テンプレートの QueueName / TopicName / FunctionName（無ければ ''）。 */
  readonly name: string;
  readonly fifo: boolean;
  readonly region: string;
  /**
   * 付けるリソースポリシー。queue / topic: ポリシー文書（置き場所入り）か null（ポリシー無し）。
   * function: Lambda::Permission の写し（AddPermission の入力、置き場所入り）のリスト。
   * リテラル ARN の通知先は 'assumed-allow-s3'。
   */
  readonly policy: unknown;
}

export interface NotificationApiInput {
  readonly NotificationConfiguration: Record<string, unknown>;
  readonly Destinations: Destination[];
}

/** 通知を持つバケット（最初の 1 つ）。 */
export function bucketOf(template: any): { name: string; nc: any } {
  for (const [name, res] of Object.entries<any>(template?.Resources ?? {})) {
    if (res?.Type === 'AWS::S3::Bucket' && isObj(res.Properties) && 'NotificationConfiguration' in res.Properties) {
      return { name, nc: res.Properties.NotificationConfiguration };
    }
  }
  throw new MapperError('no AWS::S3::Bucket with a NotificationConfiguration');
}

export function withNotification(template: any, nc: any): any {
  const t = clone(template);
  t.Resources[bucketOf(t).name].Properties.NotificationConfiguration = clone(nc);
  return t;
}

/** `{Ref: X}` / `{Fn::GetAtt: [X, A]}` / `{Fn::GetAtt: "X.A"}` -> [X, attr|undefined]。それ以外は undefined。 */
function refOf(v: unknown): [string, string | undefined] | undefined {
  if (!isObj(v) || Object.keys(v).length !== 1) return undefined;
  if (typeof v.Ref === 'string') return [v.Ref, undefined];
  const g = v['Fn::GetAtt'];
  if (Array.isArray(g) && g.length === 2 && typeof g[0] === 'string' && typeof g[1] === 'string') return [g[0], g[1]];
  if (typeof g === 'string' && g.includes('.')) return [g.slice(0, g.indexOf('.')), g.slice(g.indexOf('.') + 1)];
  return undefined;
}

const ARN_RE = /^arn:aws:(sqs|sns|lambda):([a-z0-9-]+):(\d{12}):(.+)$/;

class Mapper {
  private readonly resources: Record<string, any>;
  private readonly bucket: string;
  readonly destinations: Destination[] = [];
  private readonly index = new Map<string, number>();

  constructor(template: any) {
    this.resources = isObj(template?.Resources) ? template.Resources : {};
    this.bucket = bucketOf(template).name;
    const props = this.resources[this.bucket].Properties;
    only(props, ['NotificationConfiguration'], `Resources.${this.bucket}.Properties`);
  }

  /** ポリシー文書・Permission の値を置き場所入りの素の JSON にする。 */
  private policyValue(v: unknown, self: number, where: string): unknown {
    if (typeof v === 'string') return v.split(TEMPLATE_ACCOUNT).join(ACCOUNT_TOKEN);
    if (typeof v === 'number' || typeof v === 'boolean') return v;
    if (Array.isArray(v)) return v.map((x, i) => this.policyValue(x, self, `${where}[${i}]`));
    const r = refOf(v);
    if (r) {
      const [id, attr] = r;
      if (id === 'AWS::AccountId' && attr === undefined) return ACCOUNT_TOKEN;
      if (id === 'AWS::Region' && attr === undefined) return REGION_TOKEN;
      if (id === this.bucket) return attr === 'Arn' ? BUCKET_ARN_TOKEN : attr === undefined ? BUCKET_NAME_TOKEN : this.fail(`${where}: bucket attribute ${attr}`);
      const target = this.index.get(`resource:${id}`);
      if (target === self && (attr === 'Arn' || (attr === undefined && this.destinations[self].kind === 'topic'))) return destToken(self);
      throw new MapperError(`${where}: reference to ${id}${attr ? `.${attr}` : ''} is not this destination, the bucket or a pseudo parameter`);
    }
    if (isObj(v)) {
      if (Object.keys(v).some((k) => k.startsWith('Fn::'))) throw new MapperError(`${where}: intrinsic ${Object.keys(v).join(',')} is not mapped`);
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.policyValue(x, self, `${where}.${k}`)]));
    }
    throw new MapperError(`${where}: unsupported value ${JSON.stringify(v)}`);
  }

  private fail(msg: string): never {
    throw new MapperError(msg);
  }

  /** テンプレート内のキュー/トピックに付くポリシーリソースを 1 つの文書にまとめる（無ければ null）。 */
  private resourcePolicy(id: string, kind: DestKind, self: number): unknown {
    const docs: any[] = [];
    for (const [pid, res] of Object.entries<any>(this.resources)) {
      const isQueuePolicy = kind === 'queue' && res?.Type === 'AWS::SQS::QueuePolicy';
      const isTopicPolicy = kind === 'topic' && res?.Type === 'AWS::SNS::TopicPolicy';
      if (!isQueuePolicy && !isTopicPolicy) continue;
      const where = `Resources.${pid}.Properties`;
      const p = res.Properties;
      if (!isObj(p)) throw new MapperError(`${where}: not an object`);
      const listKey = isQueuePolicy ? 'Queues' : 'Topics';
      only(p, [listKey, 'PolicyDocument'], where);
      const targets = p[listKey];
      if (!Array.isArray(targets)) throw new MapperError(`${where}.${listKey}: not a list`);
      // Queues は Ref（キュー URL）、Topics は Ref（トピック ARN）。それ以外の形は対象を決められない
      const hit = targets.some((t, i) => {
        const r = refOf(t);
        if (!r || r[1] !== undefined) throw new MapperError(`${where}.${listKey}[${i}]: only Ref to a template resource is mapped`);
        return r[0] === id;
      });
      if (!hit) continue;
      const doc = p.PolicyDocument;
      if (!isObj(doc)) throw new MapperError(`${where}.PolicyDocument: not an object`);
      only(doc, ['Version', 'Id', 'Statement'], `${where}.PolicyDocument`);
      const stmts = Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement];
      stmts.forEach((s: unknown, i: number) => {
        if (!isObj(s)) throw new MapperError(`${where}.PolicyDocument.Statement[${i}]: not an object`);
        only(s, ['Sid', 'Effect', 'Principal', 'Action', 'Resource', 'Condition'], `${where}.PolicyDocument.Statement[${i}]`);
      });
      docs.push({ Version: doc.Version, Statement: this.policyValue(stmts, self, `${where}.PolicyDocument.Statement`) });
    }
    if (docs.length === 0) return null;
    // 同じ対象に 2 つのポリシーリソースがあると CloudFormation では後勝ち（上書き）になる。意味を決められないので落とす
    if (docs.length > 1) throw new MapperError(`${kind} ${id}: more than one policy resource targets it`);
    return canonicalJson(docs[0]);
  }

  private lambdaPermissions(id: string, self: number): unknown[] {
    const out: unknown[] = [];
    for (const [pid, res] of Object.entries<any>(this.resources)) {
      if (res?.Type !== 'AWS::Lambda::Permission') continue;
      const where = `Resources.${pid}.Properties`;
      const p = res.Properties;
      if (!isObj(p)) throw new MapperError(`${where}: not an object`);
      only(p, ['Action', 'FunctionName', 'Principal', 'SourceAccount', 'SourceArn'], where);
      const r = refOf(p.FunctionName);
      if (!r || !(r[1] === undefined || r[1] === 'Arn')) throw new MapperError(`${where}.FunctionName: only Ref / GetAtt Arn of a template function is mapped`);
      if (r[0] !== id) continue;
      const perm: Record<string, unknown> = { Action: str(p.Action, `${where}.Action`), Principal: str(p.Principal, `${where}.Principal`) };
      if (p.SourceAccount !== undefined) perm.SourceAccount = this.policyValue(p.SourceAccount, self, `${where}.SourceAccount`);
      if (p.SourceArn !== undefined) perm.SourceArn = this.policyValue(p.SourceArn, self, `${where}.SourceArn`);
      out.push(perm);
    }
    return out;
  }

  /** 通知先 1 つ -> `{{dest:n}}`。 */
  destination(v: unknown, kind: DestKind, where: string): string {
    if (typeof v === 'string') {
      const m = ARN_RE.exec(v);
      if (!m) throw new MapperError(`${where}: not a ${KINDS[kind].service} ARN: ${JSON.stringify(v)}`);
      const [, service, region, account, rest] = m;
      if (service !== KINDS[kind].service) throw new MapperError(`${where}: a ${service} ARN where a ${KINDS[kind].service} one is expected`);
      if (account !== TEMPLATE_ACCOUNT) {
        throw new MapperError(`${where}: destination in account ${account}: the single-account emulator cannot express a cross-account destination`);
      }
      let name = rest;
      if (kind === 'function') {
        const fm = /^function:([^:]+)$/.exec(rest);
        if (!fm) throw new MapperError(`${where}: only an unqualified function ARN (function:<name>) is mapped`);
        name = fm[1];
      }
      const key = `literal:${v}`;
      if (!this.index.has(key)) {
        this.index.set(key, this.destinations.length);
        this.destinations.push({ kind, origin: 'literal', name, fifo: name.endsWith('.fifo'), region, policy: 'assumed-allow-s3' });
      }
      return destToken(this.index.get(key)!);
    }
    const r = refOf(v);
    if (!r) throw new MapperError(`${where}: neither a literal ARN nor Ref / Fn::GetAtt: ${JSON.stringify(v)}`);
    const [id, attr] = r;
    const res = this.resources[id];
    if (!res) throw new MapperError(`${where}: reference to ${id}, which is not a resource of the template`);
    if (res.Type !== KINDS[kind].type) throw new MapperError(`${where}: ${id} is ${res.Type}, not ${KINDS[kind].type}`);
    // キューの ARN は GetAtt Arn（Ref は URL）、トピックの ARN は Ref（GetAtt TopicArn も可）、関数は GetAtt Arn
    const arnForm = kind === 'queue' ? attr === 'Arn' : kind === 'topic' ? attr === undefined || attr === 'TopicArn' : attr === 'Arn';
    if (!arnForm) throw new MapperError(`${where}: ${attr === undefined ? 'Ref' : `GetAtt ${attr}`} of ${res.Type} is not its ARN`);
    const key = `resource:${id}`;
    if (this.index.has(key)) return destToken(this.index.get(key)!);
    const props = res.Properties ?? {};
    if (!isObj(props)) throw new MapperError(`Resources.${id}.Properties: not an object`);
    const w = `Resources.${id}.Properties`;
    let fifo = false;
    let name = '';
    if (kind === 'queue') {
      only(props, ['FifoQueue', 'QueueName'], w);
      if (props.FifoQueue !== undefined) fifo = bool(props.FifoQueue, `${w}.FifoQueue`);
      if (props.QueueName !== undefined) name = str(props.QueueName, `${w}.QueueName`);
    } else if (kind === 'topic') {
      only(props, ['FifoTopic', 'TopicName'], w);
      if (props.FifoTopic !== undefined) fifo = bool(props.FifoTopic, `${w}.FifoTopic`);
      if (props.TopicName !== undefined) name = str(props.TopicName, `${w}.TopicName`);
    } else {
      // 関数の中身は S3 の検証に関わらない。名前以外は読むだけ（エミュレータには最小の関数を作る）
      only(props, ['Code', 'Handler', 'Runtime', 'Role', 'FunctionName', 'Timeout', 'MemorySize'], w);
      if (props.FunctionName !== undefined) name = str(props.FunctionName, `${w}.FunctionName`);
    }
    const self = this.destinations.length;
    this.index.set(key, self);
    // policy は自分の番号を知ってから読む（Resource が自分の ARN を指す）
    const dest: Destination = { kind, origin: key, name, fifo, region: TEMPLATE_REGION, policy: null };
    this.destinations.push(dest);
    const policy = kind === 'function' ? this.lambdaPermissions(id, self) : this.resourcePolicy(id, kind, self);
    this.destinations[self] = { ...dest, policy };
    return destToken(self);
  }
}

function filter(f: unknown, where: string): Record<string, unknown> {
  if (!isObj(f)) throw new MapperError(`${where}: not an object`);
  only(f, ['S3Key'], where);
  const k = f.S3Key;
  if (!isObj(k)) throw new MapperError(`${where}.S3Key: not an object`);
  only(k, ['Rules'], `${where}.S3Key`);
  if (!Array.isArray(k.Rules)) throw new MapperError(`${where}.S3Key.Rules: not a list`);
  const rules = k.Rules.map((r: unknown, i: number) => {
    const w = `${where}.S3Key.Rules[${i}]`;
    if (!isObj(r)) throw new MapperError(`${w}: not an object`);
    only(r, ['Name', 'Value'], w);
    return { Name: str(r.Name, `${w}.Name`), Value: str(r.Value, `${w}.Value`) };
  });
  return { Key: { FilterRules: rules } };
}

/**
 * CloudFormation の NotificationConfiguration -> PutBucketNotificationConfiguration の入力と通知先の記述。
 * CloudFormation の 1 設定 = 1 Event は、API の Events（リスト）の 1 要素になる（複数イベントの設定は
 * CloudFormation では書けない: 変換の向きにロスは無い）。
 */
export function mapNotification(template: any): NotificationApiInput {
  const { name, nc } = bucketOf(template);
  const where = `Resources.${name}.Properties.NotificationConfiguration`;
  if (!isObj(nc)) throw new MapperError(`${where}: not an object`);
  only(nc, ['QueueConfigurations', 'TopicConfigurations', 'LambdaConfigurations', 'EventBridgeConfiguration'], where);
  const m = new Mapper(template);
  const out: Record<string, unknown> = {};
  for (const kind of KIND_ORDER) {
    const k = KINDS[kind];
    const list = nc[k.cfnList];
    if (list === undefined) continue;
    if (!Array.isArray(list)) throw new MapperError(`${where}.${k.cfnList}: not a list`);
    out[k.apiList] = list.map((c: unknown, i: number) => {
      const w = `${where}.${k.cfnList}[${i}]`;
      if (!isObj(c)) throw new MapperError(`${w}: not an object`);
      only(c, ['Event', k.cfnKey, 'Filter'], w);
      if (c[k.cfnKey] === undefined) throw new MapperError(`${w}: no ${k.cfnKey}`);
      const api: Record<string, unknown> = { [k.apiKey]: m.destination(c[k.cfnKey], kind, `${w}.${k.cfnKey}`), Events: [str(c.Event, `${w}.Event`)] };
      if (c.Filter !== undefined) api.Filter = filter(c.Filter, `${w}.Filter`);
      return api;
    });
  }
  if (nc.EventBridgeConfiguration !== undefined) {
    const e = nc.EventBridgeConfiguration;
    const w = `${where}.EventBridgeConfiguration`;
    if (!isObj(e)) throw new MapperError(`${w}: not an object`);
    only(e, ['EventBridgeEnabled'], w);
    // false は API に対応する形が無い（EventBridgeConfiguration を送らない = 無効）
    if (e.EventBridgeEnabled === undefined || bool(e.EventBridgeEnabled, `${w}.EventBridgeEnabled`)) out.EventBridgeConfiguration = {};
  }
  return { NotificationConfiguration: out, Destinations: m.destinations };
}

// ---------------------------------------------------------------- template helpers for mutants

/** 設定リストを [kind, index, config] で。 */
function configs(nc: any): [DestKind, number, any][] {
  const out: [DestKind, number, any][] = [];
  for (const kind of KIND_ORDER) for (const [i, c] of (nc?.[KINDS[kind].cfnList] ?? []).entries()) out.push([kind, i, c]);
  return out;
}

/** リソースを消し、DependsOn からも外す（ぶら下がった DependsOn はエンジンの ERROR になり「捕捉」に化ける）。 */
export function removeResource(template: any, id: string): any {
  const t = clone(template);
  delete t.Resources[id];
  for (const res of Object.values<any>(t.Resources)) {
    if (res.DependsOn === id) delete res.DependsOn;
    else if (Array.isArray(res.DependsOn)) {
      res.DependsOn = res.DependsOn.filter((d: string) => d !== id);
      if (res.DependsOn.length === 0) delete res.DependsOn;
    }
  }
  return t;
}

const s3Principal = { Service: 's3.amazonaws.com' };
const sourceAccount = { StringEquals: { 'aws:SourceAccount': { Ref: 'AWS::AccountId' } } };

export interface NewDest { kind: DestKind; fifo?: boolean; policy?: boolean; literal?: string }

/** 通知先を 1 つ足し（テンプレートのリソース + ポリシー、またはリテラル ARN）、設定に書く値を返す。 */
function addDestination(t: any, d: NewDest, tag: string): unknown {
  if (d.literal) return d.literal;
  const id = `PfMut${tag}`;
  const bucket = bucketOf(t).name;
  const dependOn = (pid: string) => {
    const b = t.Resources[bucket];
    b.DependsOn = [...new Set([...(Array.isArray(b.DependsOn) ? b.DependsOn : b.DependsOn ? [b.DependsOn] : []), pid])];
  };
  if (d.kind === 'queue') {
    t.Resources[id] = { Type: 'AWS::SQS::Queue', ...(d.fifo ? { Properties: { FifoQueue: true } } : {}) };
    if (d.policy !== false) {
      t.Resources[`${id}Policy`] = {
        Type: 'AWS::SQS::QueuePolicy',
        Properties: {
          Queues: [{ Ref: id }],
          PolicyDocument: {
            Version: '2012-10-17',
            Statement: [{ Effect: 'Allow', Principal: s3Principal, Action: 'sqs:SendMessage', Resource: { 'Fn::GetAtt': [id, 'Arn'] }, Condition: sourceAccount }],
          },
        },
      };
      dependOn(`${id}Policy`);
    }
    return { 'Fn::GetAtt': [id, 'Arn'] };
  }
  if (d.kind === 'topic') {
    t.Resources[id] = { Type: 'AWS::SNS::Topic', ...(d.fifo ? { Properties: { FifoTopic: true } } : {}) };
    if (d.policy !== false) {
      t.Resources[`${id}Policy`] = {
        Type: 'AWS::SNS::TopicPolicy',
        Properties: {
          Topics: [{ Ref: id }],
          PolicyDocument: {
            Version: '2012-10-17',
            Statement: [{ Effect: 'Allow', Principal: s3Principal, Action: 'sns:Publish', Resource: { Ref: id }, Condition: sourceAccount }],
          },
        },
      };
      dependOn(`${id}Policy`);
    }
    return { Ref: id };
  }
  t.Resources[`${id}Role`] = {
    Type: 'AWS::IAM::Role',
    Properties: {
      AssumeRolePolicyDocument: {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }],
      },
    },
  };
  t.Resources[id] = {
    Type: 'AWS::Lambda::Function',
    Properties: { Runtime: 'python3.12', Handler: 'index.handler', Role: { 'Fn::GetAtt': [`${id}Role`, 'Arn'] }, Code: { ZipFile: 'def handler(e, c):\n  return 0\n' } },
  };
  if (d.policy !== false) {
    t.Resources[`${id}Permission`] = {
      Type: 'AWS::Lambda::Permission',
      Properties: {
        Action: 'lambda:InvokeFunction', FunctionName: { 'Fn::GetAtt': [id, 'Arn'] }, Principal: 's3.amazonaws.com', SourceAccount: { Ref: 'AWS::AccountId' },
      },
    };
    dependOn(`${id}Permission`);
  }
  return { 'Fn::GetAtt': [id, 'Arn'] };
}

/** 設定 (kind, i) の通知先を d に付け替えた（必要なら別の設定リストへ移した）テンプレート。 */
export function retarget(template: any, kind: DestKind, i: number, d: NewDest, tag: string): any {
  const t = clone(template);
  const nc = bucketOf(t).nc;
  const from = KINDS[kind];
  const [c] = nc[from.cfnList].splice(i, 1);
  if (nc[from.cfnList].length === 0) delete nc[from.cfnList];
  const to = KINDS[d.kind];
  const entry: any = { Event: c.Event, [to.cfnKey]: addDestination(t, d, tag) };
  if (c.Filter !== undefined) entry.Filter = c.Filter;
  (nc[to.cfnList] ??= []).push(entry);
  t.Resources[bucketOf(t).name].Properties.NotificationConfiguration = nc;
  return t;
}

/** 通知を持つバケットと、それ以外のリソース（差分表示用）。 */
function focus(template: any): unknown {
  const { name, nc } = bucketOf(template);
  const others = Object.fromEntries(Object.entries<any>(template.Resources).filter(([k]) => k !== name));
  return { NotificationConfiguration: nc, Resources: others };
}

// ---------------------------------------------------------------- mutants

/** 有効なイベント名は S3 の API モデル（SDK の Event enum）から。無効側は手で（形の崩れ、大文字小文字、存在しない枝）。 */
export const VALID_EVENTS: string[] = Object.values(S3Event).map(String).sort();
export const INVALID_EVENTS = [
  's3:ObjectCreated:Uploaded', 's3:ObjectCreated', 's3:objectcreated:put', 's3:ObjectCreated:PUT', 's3:*', 'ObjectCreated:Put',
  's3:ObjectRemoved:DeleteMarker', 's3:ObjectRestore:*:Post', 's3:ObjectCreated:* ', '',
];

type FilterRules = { Name: string; Value: string }[];
const FILTERS: FilterRules[] = [
  [{ Name: 'prefix', Value: 'a/' }],
  [{ Name: 'suffix', Value: '.jpg' }],
  [{ Name: 'prefix', Value: 'a/' }, { Name: 'suffix', Value: '.jpg' }],
  [{ Name: 'suffix', Value: '.jpg' }, { Name: 'prefix', Value: 'a/' }],
  [{ Name: 'prefix', Value: 'a/' }, { Name: 'prefix', Value: 'b/' }],
  [{ Name: 'prefix', Value: 'a/' }, { Name: 'prefix', Value: 'a/' }],
  [{ Name: 'suffix', Value: '.jpg' }, { Name: 'suffix', Value: '.png' }],
  [{ Name: 'prefix', Value: 'a/' }, { Name: 'suffix', Value: '.jpg' }, { Name: 'prefix', Value: 'b/' }],
  [{ Name: 'Prefix', Value: 'a/' }],
  [{ Name: 'PREFIX', Value: 'a/' }],
  [{ Name: 'Suffix', Value: '.jpg' }],
  [{ Name: 'prefix', Value: 'a/' }, { Name: 'Prefix', Value: 'b/' }],
  [{ Name: 'Prefix', Value: 'a/' }, { Name: 'Suffix', Value: '.jpg' }],
  [{ Name: 'other', Value: 'a/' }],
  [{ Name: 'prefix', Value: '' }],
  [{ Name: 'suffix', Value: '' }],
  [{ Name: 'prefix', Value: 'x'.repeat(1024) }],
  [{ Name: 'prefix', Value: 'x'.repeat(1025) }],
  [],
];
const withFilter = (c: any, rules: FilterRules | undefined) => {
  const n = clone(c);
  if (rules === undefined) delete n.Filter; else n.Filter = { S3Key: { Rules: rules } };
  return n;
};

/** 付け替え先。テンプレート内のリソース（ポリシー有り/無し、FIFO）、リテラル ARN（同/別リージョン、FIFO）。 */
const A = TEMPLATE_ACCOUNT;
export const RETARGETS: [string, NewDest][] = [
  ['queue', { kind: 'queue' }],
  ['queue-fifo', { kind: 'queue', fifo: true }],
  ['queue-no-policy', { kind: 'queue', policy: false }],
  ['topic', { kind: 'topic' }],
  ['topic-fifo', { kind: 'topic', fifo: true }],
  ['topic-no-policy', { kind: 'topic', policy: false }],
  ['function', { kind: 'function' }],
  ['function-no-permission', { kind: 'function', policy: false }],
  ['literal-queue', { kind: 'queue', literal: `arn:aws:sqs:us-east-1:${A}:pf-q` }],
  ['literal-queue-fifo', { kind: 'queue', literal: `arn:aws:sqs:us-east-1:${A}:pf-q.fifo` }],
  ['literal-queue-other-region', { kind: 'queue', literal: `arn:aws:sqs:us-west-2:${A}:pf-q` }],
  ['literal-topic', { kind: 'topic', literal: `arn:aws:sns:us-east-1:${A}:pf-t` }],
  ['literal-topic-fifo', { kind: 'topic', literal: `arn:aws:sns:us-east-1:${A}:pf-t.fifo` }],
  ['literal-topic-other-region', { kind: 'topic', literal: `arn:aws:sns:eu-west-1:${A}:pf-t` }],
  ['literal-function', { kind: 'function', literal: `arn:aws:lambda:us-east-1:${A}:function:pf-f` }],
  ['literal-function-other-region', { kind: 'function', literal: `arn:aws:lambda:us-west-2:${A}:function:pf-f` }],
];

function* gEvent(t: any): Iterable<Mutant> {
  const nc = bucketOf(t).nc;
  for (const [kind, i, c] of configs(nc)) {
    for (const ev of [...VALID_EVENTS, ...INVALID_EVENTS]) {
      if (ev === c.Event) continue;
      const n = clone(nc); n[KINDS[kind].cfnList][i].Event = ev;
      yield [VALID_EVENTS.includes(ev) ? 'event-valid' : 'event-invalid', withNotification(t, n)];
    }
  }
}

function* gFilter(t: any): Iterable<Mutant> {
  const nc = bucketOf(t).nc;
  for (const [kind, i, c] of configs(nc)) {
    for (const f of [undefined, ...FILTERS]) {
      const n = clone(nc); n[KINDS[kind].cfnList][i] = withFilter(c, f);
      yield [f === undefined ? 'omission' : 'filter-rules', withNotification(t, n)];
    }
  }
}

function* gRetarget(t: any): Iterable<Mutant> {
  for (const [kind, i] of configs(bucketOf(t).nc)) {
    for (const [label, d] of RETARGETS) yield [`destination-${label}`, retarget(t, kind, i, d, `${kind}${i}`)];
  }
}

/** ポリシーとその中身: リソースごと外す、Condition を外す/別アカウントにする、Principal / Action を変える。 */
function* gPolicy(t: any): Iterable<Mutant> {
  for (const [id, res] of Object.entries<any>(t.Resources)) {
    if (!['AWS::SQS::QueuePolicy', 'AWS::SNS::TopicPolicy', 'AWS::Lambda::Permission'].includes(res.Type)) continue;
    yield ['policy-omission', removeResource(t, id)];
    if (res.Type === 'AWS::Lambda::Permission') {
      let n = clone(t); delete n.Resources[id].Properties.SourceAccount; yield ['policy-condition', n];
      n = clone(t); n.Resources[id].Properties.SourceAccount = '111122223333'; yield ['policy-condition', n];
      n = clone(t); n.Resources[id].Properties.Principal = 'sns.amazonaws.com'; yield ['policy-principal', n];
      continue;
    }
    const stmts = res.Properties?.PolicyDocument?.Statement;
    if (!Array.isArray(stmts)) continue;
    for (const [si, s] of stmts.entries()) {
      const at = (f: (x: any) => void) => { const n = clone(t); f(n.Resources[id].Properties.PolicyDocument.Statement[si]); return n; };
      if (s.Condition) {
        yield ['policy-condition', at((x) => { delete x.Condition; })];
        yield ['policy-condition', at((x) => { x.Condition = { StringEquals: { 'aws:SourceAccount': '111122223333' } }; })];
        yield ['policy-condition', at((x) => { x.Condition = { ArnLike: { 'aws:SourceArn': 'arn:aws:s3:::some-other-bucket' } }; })];
      }
      yield ['policy-principal', at((x) => { x.Principal = { Service: 'sns.amazonaws.com' }; })];
      yield ['policy-principal', at((x) => { x.Principal = '*'; })];
      yield ['policy-effect', at((x) => { x.Effect = 'Deny'; })];
      yield ['policy-action', at((x) => { x.Action = res.Type === 'AWS::SQS::QueuePolicy' ? 'sqs:ReceiveMessage' : 'sns:Subscribe'; })];
      yield ['policy-action', at((x) => { x.Action = res.Type === 'AWS::SQS::QueuePolicy' ? 'sqs:*' : 'sns:*'; })];
    }
  }
}

/** 2 つ目の設定を足す（重複、同じ/違うイベント、プレフィックスの包含、別の通知先種別）。 */
function* gSecond(t: any): Iterable<Mutant> {
  const nc = bucketOf(t).nc;
  const all = configs(nc);
  if (all.length === 0) return;
  const [kind, , c] = all[0];
  const add = (label: string, f: (x: any) => void, to?: NewDest) => {
    const n = clone(t);
    const nnc = bucketOf(n).nc;
    const second = clone(c);
    f(second);
    if (to) {
      delete second[KINDS[kind].cfnKey];
      second[KINDS[to.kind].cfnKey] = addDestination(n, to, 'Second');
      (nnc[KINDS[to.kind].cfnList] ??= []).push(second);
    } else {
      nnc[KINDS[kind].cfnList].push(second);
    }
    return [label, n] as Mutant;
  };
  yield add('duplication', () => undefined);
  yield add('second-config', (x) => { x.Event = 's3:ObjectRemoved:*'; });
  yield add('second-config', (x) => { x.Event = x.Event === 's3:ObjectCreated:Put' ? 's3:ObjectCreated:*' : 's3:ObjectCreated:Put'; });
  yield add('second-config', (x) => { x.Filter = { S3Key: { Rules: [{ Name: 'prefix', Value: 'zz/' }] } }; });
  yield add('second-config', () => undefined, { kind: 'topic' });
  yield add('second-config', () => undefined, { kind: 'function' });
  yield add('second-config', (x) => { x.Filter = { S3Key: { Rules: [{ Name: 'prefix', Value: 'zz/' }] } }; }, { kind: 'topic' });
}

function* gEventBridge(t: any): Iterable<Mutant> {
  const nc = bucketOf(t).nc;
  if (nc.EventBridgeConfiguration === undefined) {
    let n = clone(nc); n.EventBridgeConfiguration = { EventBridgeEnabled: true }; yield ['eventbridge', withNotification(t, n)];
    n = { EventBridgeConfiguration: { EventBridgeEnabled: true } }; yield ['eventbridge', withNotification(t, n)];
  }
  yield ['omission', withNotification(t, {})];
}

const GENERIC = [gEvent, gFilter, gRetarget, gPolicy, gSecond, gEventBridge];

const N = 'pf-s3-notification-';

/** 重なりのルール用: 2 つの設定のフィルタとイベントの組み合わせ。 */
const OVERLAP_FILTERS: (FilterRules | undefined)[] = [
  undefined,
  [{ Name: 'prefix', Value: 'a/' }],
  [{ Name: 'prefix', Value: 'a/b/' }],
  [{ Name: 'prefix', Value: 'b/' }],
  [{ Name: 'prefix', Value: 'A/' }],
  [{ Name: 'suffix', Value: '.jpg' }],
  [{ Name: 'suffix', Value: 'x.jpg' }],
  [{ Name: 'suffix', Value: '.png' }],
  [{ Name: 'prefix', Value: 'a/' }, { Name: 'suffix', Value: '.jpg' }],
  [{ Name: 'prefix', Value: 'a/' }, { Name: 'suffix', Value: '.png' }],
  [{ Name: 'prefix', Value: 'b/' }, { Name: 'suffix', Value: '.jpg' }],
];
const OVERLAP_EVENTS: [string, string][] = [
  ['s3:ObjectCreated:*', 's3:ObjectCreated:Put'],
  ['s3:ObjectCreated:Put', 's3:ObjectCreated:Post'],
  ['s3:ObjectCreated:*', 's3:ObjectRemoved:*'],
  ['s3:ObjectRemoved:*', 's3:ObjectRemoved:DeleteMarkerCreated'],
  ['s3:ObjectCreated:Put', 's3:ObjectCreated:Put'],
];

function* specific(ruleId: string, pass: any): Iterable<Mutant> {
  if (ruleId === `${N}overlapping-filters`) {
    const nc = bucketOf(pass).nc;
    const [kind] = configs(nc)[0];
    const list = KINDS[kind].cfnList;
    for (const fa of OVERLAP_FILTERS) {
      for (const fb of OVERLAP_FILTERS) {
        const n = clone(nc); n[list][0] = withFilter(n[list][0], fa); n[list][1] = withFilter(n[list][1], fb);
        yield ['overlap-filter-pair', withNotification(pass, n)];
      }
    }
    for (const [ea, eb] of OVERLAP_EVENTS) {
      for (const f of [undefined, [{ Name: 'prefix', Value: 'a/' }], [{ Name: 'suffix', Value: '.jpg' }]] as (FilterRules | undefined)[]) {
        const n = clone(nc);
        n[list][0] = { ...withFilter(n[list][0], f), Event: ea };
        n[list][1] = { ...withFilter(n[list][1], f), Event: eb };
        yield ['overlap-event-pair', withNotification(pass, n)];
      }
    }
    // 同じフィルタで別の通知先種別（重なりは通知先をまたいで判定されるか）
    for (const to of ['topic', 'function'] as DestKind[]) {
      const n = clone(nc); n[list][1] = withFilter(n[list][1], [{ Name: 'prefix', Value: 'a/b/' }]);
      yield ['overlap-cross-destination', retarget(withNotification(pass, n), kind, 1, { kind: to }, 'Cross')];
    }
  }
  if (ruleId === `${N}fifo-queue` || ruleId === `${N}fifo-topic`) {
    // FIFO 通知先にフィルタ・別イベント・EventBridge を足しても拒否は変わらないか
    const kind: DestKind = ruleId.endsWith('queue') ? 'queue' : 'topic';
    const nc = bucketOf(pass).nc;
    const [k0, i0] = configs(nc)[0];
    for (const ev of ['s3:ObjectRemoved:*', 's3:ObjectCreated:Put', 's3:ObjectRestore:Completed']) {
      const n = clone(nc); configs(n).find(([k, i]) => k === k0 && i === i0)![2].Event = ev;
      yield ['fifo-variant', retarget(withNotification(pass, n), k0, i0, { kind, fifo: true }, 'Fifo')];
    }
    for (const f of [[{ Name: 'prefix', Value: 'a/' }], [{ Name: 'suffix', Value: '.jpg' }]] as FilterRules[]) {
      const n = clone(nc); n[KINDS[k0].cfnList][i0] = withFilter(n[KINDS[k0].cfnList][i0], f);
      yield ['fifo-variant', retarget(withNotification(pass, n), k0, i0, { kind, fifo: true }, 'Fifo')];
    }
    yield ['fifo-variant', retarget(pass, k0, i0, { kind, fifo: true, policy: false }, 'Fifo')];
  }
}

// ---------------------------------------------------------------- emulator call

interface Clients { s3: S3Client; sts: STSClient; iam: IAMClient; perRegion: Map<string, { sqs: SQSClient; sns: SNSClient; lambda: LambdaClient }> }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const s3 = new S3Client({ ...clientConfig(conn), forcePathStyle: true, disableS3ExpressSessionAuth: true });
    const sts = new STSClient(clientConfig(conn));
    const iam = new IAMClient(clientConfig(conn));
    for (const x of [s3, sts, iam]) localOnly(x as any, host);
    c = { s3, sts, iam, perRegion: new Map() };
    clientCache.set(conn, c);
  }
  return c;
}
function regional(conn: EmulatorConnection, region: string) {
  const c = clients(conn);
  let r = c.perRegion.get(region);
  if (!r) {
    const host = new URL(conn.endpoint).hostname;
    const cfg = { ...clientConfig(conn), region };
    r = { sqs: new SQSClient(cfg), sns: new SNSClient(cfg), lambda: new LambdaClient(cfg) };
    for (const x of Object.values(r)) localOnly(x as any, host);
    c.perRegion.set(region, r);
  }
  return r;
}

const accountCache = new WeakMap<EmulatorConnection, Promise<string>>();
function emulatorAccount(conn: EmulatorConnection): Promise<string> {
  let p = accountCache.get(conn);
  if (!p) {
    p = clients(conn).sts.send(new GetCallerIdentityCommand({})).then((r) => String(r.Account));
    accountCache.set(conn, p);
  }
  return p;
}

const roleCache = new WeakMap<EmulatorConnection, Promise<string>>();
function lambdaRole(conn: EmulatorConnection): Promise<string> {
  let p = roleCache.get(conn);
  if (!p) {
    p = clients(conn).iam.send(new CreateRoleCommand({
      RoleName: `pfn-lambda-${randomBytes(6).toString('hex')}`,
      AssumeRolePolicyDocument: JSON.stringify({
        Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }],
      }),
    })).then((r) => String(r.Role?.Arn));
    roleCache.set(conn, p);
  }
  return p;
}

/** 1 ファイルだけの無圧縮 zip（Lambda の最小コード）。 */
export function zipOne(name: string, content: string): Buffer {
  const data = Buffer.from(content);
  const fname = Buffer.from(name);
  const crc = zlib.crc32(data);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x21, 12);
  local.writeUInt32LE(crc, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(fname.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(0x21, 14);
  central.writeUInt32LE(crc, 16); central.writeUInt32LE(data.length, 20); central.writeUInt32LE(data.length, 24); central.writeUInt16LE(fname.length, 28);
  const cdOffset = local.length + fname.length + data.length;
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + fname.length, 12); end.writeUInt32LE(cdOffset, 16);
  return Buffer.concat([local, fname, data, central, fname, end]);
}

/** 置き場所（`{{...}}`）を実物に差し替える。 */
function fill(v: unknown, subst: Record<string, string>): unknown {
  if (typeof v === 'string') return v.replace(/\{\{[^}]+\}\}/g, (m) => subst[m] ?? m);
  if (Array.isArray(v)) return v.map((x) => fill(x, subst));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fill(x, subst)]));
  return v;
}

/**
 * 往復の比較用に寄せる: Id（サービスが振る）は捨て、FilterRule の Name は小文字に（S3 は大文字小文字を区別せずに受け、
 * Prefix / Suffix で返す）。送った側にも同じものを掛ける。
 */
export function normalizeGet(got: Record<string, any>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const kind of KIND_ORDER) {
    const list = got[KINDS[kind].apiList];
    if (!Array.isArray(list)) continue;
    out[KINDS[kind].apiList] = list.map((c: any) => {
      const { Id: _id, ...rest } = c;
      if (rest.Filter?.Key?.FilterRules) {
        rest.Filter = { Key: { FilterRules: rest.Filter.Key.FilterRules.map((r: any) => ({ Name: String(r.Name).toLowerCase(), Value: r.Value })) } };
      }
      return rest;
    });
  }
  if (got.EventBridgeConfiguration !== undefined) out.EventBridgeConfiguration = got.EventBridgeConfiguration;
  return out;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: NotificationApiInput;
  try {
    input = mapNotification(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
  const hex = randomBytes(5).toString('hex');
  const bucket = `pfn-${hex}`;
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const cleanup: (() => Promise<unknown>)[] = [];
  try {
    let account: string;
    try {
      account = await emulatorAccount(conn);
      await c.s3.send(new CreateBucketCommand({ Bucket: bucket }));
      cleanup.push(() => c.s3.send(new DeleteBucketCommand({ Bucket: bucket })));
    } catch (e) {
      return fail('create_bucket', e);
    }
    const subst: Record<string, string> = {
      [ACCOUNT_TOKEN]: account, [BUCKET_ARN_TOKEN]: `arn:aws:s3:::${bucket}`, [BUCKET_NAME_TOKEN]: bucket, [REGION_TOKEN]: conn.region,
    };
    // 通知先を作る（ポリシーの Resource は自分の ARN を指すので、ARN が決まってから付ける）
    for (const [i, d] of input.Destinations.entries()) {
      const r = regional(conn, d.region);
      const base = `pfn${hex}${i}`;
      // 名前は衝突しないよう接頭辞を付け、.fifo などの末尾はそのまま残す（SNS の ARN パターンは名前で判定する）
      const name = (d.name ? `${base}-${d.name}` : base + (d.fifo && d.kind !== 'function' ? '.fifo' : '')).slice(-80);
      try {
        if (d.kind === 'queue') {
          const q = await r.sqs.send(new CreateQueueCommand({ QueueName: name, Attributes: d.fifo ? { FifoQueue: 'true' } : undefined }));
          cleanup.push(() => r.sqs.send(new DeleteQueueCommand({ QueueUrl: q.QueueUrl })));
          subst[destToken(i)] = `arn:aws:sqs:${d.region}:${account}:${name}`;
          const doc = d.policy === 'assumed-allow-s3'
            ? { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: s3Principal, Action: 'sqs:SendMessage', Resource: destToken(i) }] }
            : d.policy;
          if (doc) await r.sqs.send(new SetQueueAttributesCommand({ QueueUrl: q.QueueUrl, Attributes: { Policy: JSON.stringify(fill(doc, subst)) } }));
        } else if (d.kind === 'topic') {
          const t = await r.sns.send(new CreateTopicCommand({ Name: name, Attributes: d.fifo ? { FifoTopic: 'true' } : undefined }));
          cleanup.push(() => r.sns.send(new DeleteTopicCommand({ TopicArn: t.TopicArn })));
          subst[destToken(i)] = String(t.TopicArn);
          const doc = d.policy === 'assumed-allow-s3'
            ? { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: s3Principal, Action: 'sns:Publish', Resource: destToken(i) }] }
            : d.policy;
          if (doc) await r.sns.send(new SetTopicAttributesCommand({ TopicArn: t.TopicArn, AttributeName: 'Policy', AttributeValue: JSON.stringify(fill(doc, subst)) }));
        } else {
          const fname = name.replace(/[^A-Za-z0-9_-]/g, '-').slice(-64);
          const f = await r.lambda.send(new CreateFunctionCommand({
            FunctionName: fname, Runtime: 'python3.12', Handler: 'index.handler', Role: await lambdaRole(conn),
            Code: { ZipFile: zipOne('index.py', 'def handler(e, c):\n  return 0\n') },
          }));
          cleanup.push(() => r.lambda.send(new DeleteFunctionCommand({ FunctionName: fname })));
          subst[destToken(i)] = String(f.FunctionArn);
          const perms = d.policy === 'assumed-allow-s3' ? [{ Action: 'lambda:InvokeFunction', Principal: 's3.amazonaws.com' }] : (d.policy as any[]);
          for (const [pi, p] of perms.entries()) {
            const filled = fill(p, subst) as any;
            await r.lambda.send(new AddPermissionCommand({ FunctionName: fname, StatementId: `s${pi}`, ...filled }));
          }
        }
      } catch (e) {
        return fail(`prerequisite-${d.kind}`, e);
      }
    }
    const nc = fill(input.NotificationConfiguration, subst) as any;
    try {
      await c.s3.send(new PutBucketNotificationConfigurationCommand({ Bucket: bucket, NotificationConfiguration: nc }));
    } catch (e) {
      const se = serviceError(e);
      if (!se) return fail('put', e);
      if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
    }
    let got: any;
    try {
      got = await c.s3.send(new GetBucketNotificationConfigurationCommand({ Bucket: bucket }));
    } catch (e) {
      return fail('get', e);
    }
    return { outcome: 'accepted', roundTripMismatches: subsetMismatches(canonicalJson(normalizeGet(nc)), canonicalJson(normalizeGet(got))) };
  } finally {
    // バケットの通知を先に消さないと削除できない実装もあるので、作った順の逆に
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- known gaps

/** API と CloudFormation の差で、本物の AWS で測ったもの。まだ無い（測っていない差は載せない）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const s3Notification: ApiFamily = {
  name: 's3-notification',
  resourceTypes: [
    'AWS::S3::Bucket', 'AWS::SQS::Queue', 'AWS::SQS::QueuePolicy', 'AWS::SNS::Topic', 'AWS::SNS::TopicPolicy',
    'AWS::Lambda::Function', 'AWS::Lambda::Permission', 'AWS::IAM::Role',
  ],
  selectRules: (ids) => ids.filter((id) => /^pf-s3-notification-/.test(id)).sort(),
  // どの fail テンプレートも API 入力で表せる（別リージョンの通知先も、エミュレータはリージョンごとに資源を持つので
  // その場に作れる）。CloudFormation にしか無い区別は無い。
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput: mapNotification,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    yield ['base-pass', pass];
    // fail テンプレートは通知先リソースの形まで違う（リテラルの FIFO ARN など）ので、そのまま対照にする
    yield ['base-fail', fail];
    for (const g of GENERIC) yield* g(pass);
    yield* specific(ruleId, pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const { nc } = bucketOf(template);
    const all = configs(nc);
    for (const [kind, i, c] of all) {
      const list = KINDS[kind].cfnList;
      if (all.length > 1) {
        const n = clone(nc); n[list].splice(i, 1); if (n[list].length === 0) delete n[list];
        yield [`remove ${list}[${i}]`, withNotification(template, n)];
      }
      if (c.Filter !== undefined) {
        const n = clone(nc); delete n[list][i].Filter; yield [`remove ${list}[${i}].Filter`, withNotification(template, n)];
        const rules = c.Filter?.S3Key?.Rules;
        if (Array.isArray(rules) && rules.length > 1) {
          for (let r = 0; r < rules.length; r++) {
            const m = clone(nc); m[list][i].Filter.S3Key.Rules.splice(r, 1); yield [`remove ${list}[${i}].Filter rule[${r}]`, withNotification(template, m)];
          }
        }
      }
    }
    if (nc.EventBridgeConfiguration !== undefined && all.length > 0) {
      const n = clone(nc); delete n.EventBridgeConfiguration; yield ['remove EventBridgeConfiguration', withNotification(template, n)];
    }
    // 参照されなくなったリソース（付け替えで残った通知先やポリシー）
    const text = JSON.stringify(nc);
    for (const [id, res] of Object.entries<any>(template.Resources)) {
      if (res.Type === 'AWS::S3::Bucket') continue;
      const referenced = text.includes(`"${id}"`) || JSON.stringify(template.Resources).split(`"${id}"`).length > 2;
      if (!referenced) yield [`remove unreferenced ${id}`, removeResource(template, id)];
    }
  },
  focus,
};
