/**
 * emulator-sweep の Application Auto Scaling ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Application Auto Scaling リソースを API で作る:
 *   AWS::ApplicationAutoScaling::ScalableTarget -> RegisterScalableTarget（Tags の Key/Value リストは API のマップに）、
 *                                                  ScheduledActions の 1 件ずつ PutScheduledAction（StartTime / EndTime は Date に）
 *   AWS::ApplicationAutoScaling::ScalingPolicy  -> PutScalingPolicy（ScalingTargetId は ResourceId / ScalableDimension /
 *                                                  ServiceNamespace に開く。CloudFormation の Ref は "<ResourceId>|<ScalableDimension>|<ServiceNamespace>"）
 * スケーラブルターゲットを先に、ポリシーを後に（CloudFormation も Ref でこの順になる）。読み戻しは DescribeScalableTargets /
 * DescribeScheduledActions / DescribeScalingPolicies。片付けはポリシー、スケジュール、ターゲットの順に消す。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-application-auto-scaling の *Request$）をたどって写す。CloudFormation と API は
 * 同じ名前で、違うのは ScalableTarget の Tags（リスト -> マップ）と ScheduledActions（別の呼び出し）、ScalingPolicy の
 * ScalingTargetId（API の入力に無い）だけ。それ以外の知らない項目は MapperError（黙って捨てない）。ScalingTargetId と
 * ResourceId などを両方書く・どちらも書かないのは CloudFormation のハンドラの検査なので、これも MapperError。
 *
 * 前提リソース: エミュレータはスケール対象を引く（`DynamoDB table does not exist: table/t1`、`ECS service doesn't exist`、
 * `Cannot find alias arn`、`ElastiCache replication group doesn't exist`、`EMR instance group doesn't exist`、2026-12-13 に実測）。
 * テンプレートの ECS / DynamoDB / Lambda リソースを写すのではなく、ResourceId の形から対象をエミュレータに作る:
 *   service/<cluster>/<service>          -> ECS サービス。エミュレータは削除したものも数えてクラスターを 64 個、サービスを 64 個
 *                                           までしか持てない（2026-12-13 に実測）ので、接続ごとに 1 つのクラスター（SHARED_CLUSTER）と
 *                                           使い回すサービス（cdkpf-aas-svc-<n>、テンプレートの中で出てきた順）を作り、ResourceId の
 *                                           service/<cluster>/<service> を送る直前にそれへ差し替える（形の検査は変わらない）
 *   table/<t>[/index/<i>]                -> DynamoDB テーブル。テンプレートに同じ TableName の AWS::DynamoDB::Table があれば
 *                                           その AttributeDefinitions / KeySchema / BillingMode / ProvisionedThroughput /
 *                                           GlobalSecondaryIndexes で、無ければ PROVISIONED 1/1 の最小のテーブル（index なら GSI 付き）
 *   function:<f>:<qualifier>             -> Lambda 関数（共有のロールで）+ バージョン 1、修飾子が名前ならそのエイリアス
 *   replication-group/<id>               -> ElastiCache レプリケーショングループ（creating のままでもエミュレータは登録を受ける）
 * それ以外（EMR など）は作らない。作った対象は接続の間使い回す（消さない）。作れなかった、またはエミュレータが
 * 「対象が無い」と答えた呼び出しは inconclusive（stage target）にする（本物の AWS でも対象が無いのはテンプレートの外の話）。
 * RoleARN はエミュレータが引かず、サービスリンクロールのある名前空間では SLR に置き換えて返す（実測）ので往復では比べない。
 */
import { createHash } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as aasSdk from '@aws-sdk/client-application-auto-scaling';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  ApplicationAutoScalingClient, DeleteScalingPolicyCommand, DeleteScheduledActionCommand, DeregisterScalableTargetCommand,
  DescribeScalableTargetsCommand, DescribeScalingPoliciesCommand, DescribeScheduledActionsCommand, PutScalingPolicyCommand,
  PutScheduledActionCommand, RegisterScalableTargetCommand,
} from '@aws-sdk/client-application-auto-scaling';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTableCommand, DeleteTableCommand, DescribeTableCommand, DynamoDBClient } from '@aws-sdk/client-dynamodb';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateClusterCommand, CreateServiceCommand, DescribeServicesCommand, ECSClient, RegisterTaskDefinitionCommand } from '@aws-sdk/client-ecs';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateReplicationGroupCommand, DescribeReplicationGroupsCommand, ElastiCacheClient } from '@aws-sdk/client-elasticache';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, GetRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateAliasCommand, CreateFunctionCommand, GetAliasCommand, GetFunctionConfigurationCommand, LambdaClient, PublishVersionCommand,
} from '@aws-sdk/client-lambda';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- constants

const NS = 'AWS::ApplicationAutoScaling::';
const TARGET = `${NS}ScalableTarget`;
const POLICY = `${NS}ScalingPolicy`;
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
/** 接続ごとに 1 つ作る ECS クラスター（ResourceId の service/<cluster>/ をこれに差し替える）。 */
export const SHARED_CLUSTER = 'cdkpf-aas-shared';

/** テンプレートに居てよい、写さない種類（スケール対象は ResourceId から作る）。Ref / GetAtt は名前に解決する。 */
const PREREQ_TYPES = new Set([
  'AWS::ECS::Cluster', 'AWS::ECS::TaskDefinition', 'AWS::ECS::Service', 'AWS::DynamoDB::Table', 'AWS::IAM::Role',
  'AWS::Lambda::Function', 'AWS::Lambda::Version', 'AWS::Lambda::Alias', 'AWS::ElastiCache::ReplicationGroup',
]);

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

const lit = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);

/** Ref / GetAtt の値（前提リソースは名前に、ScalableTarget は CloudFormation の Ref の形に）。 */
function refValue(resources: Record<string, any>, id: string, attr?: string): string | undefined {
  const r = resources[id];
  if (!isObj(r)) return undefined;
  const p = isObj(r.Properties) ? r.Properties : {};
  switch (r.Type) {
    case TARGET: {
      if (attr !== undefined && attr !== 'Id') return undefined;
      const [a, b, c] = [lit(p.ResourceId), lit(p.ScalableDimension), lit(p.ServiceNamespace)];
      return a !== undefined && b !== undefined && c !== undefined ? `${a}|${b}|${c}` : undefined;
    }
    case 'AWS::ECS::Cluster': return attr === undefined ? lit(p.ClusterName) : undefined;
    case 'AWS::ECS::Service': return attr === 'Name' ? lit(p.ServiceName) : undefined;
    case 'AWS::DynamoDB::Table': return attr === undefined ? lit(p.TableName) : undefined;
    case 'AWS::Lambda::Function': return attr === undefined ? lit(p.FunctionName) : undefined;
    case 'AWS::Lambda::Alias': return attr === 'Name' ? lit(p.Name) : undefined;
    case 'AWS::Lambda::Version': return attr === 'Version' ? '1' : undefined;
    case 'AWS::ElastiCache::ReplicationGroup': return attr === undefined ? lit(p.ReplicationGroupId) : undefined;
    case 'AWS::IAM::Role': return attr === 'Arn' ? `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-${hexOf(id, 8)}` : undefined;
    default: return undefined;
  }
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

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'number') return x[0];
  return x;
};

function stringMap(v: unknown, where: string): Record<string, string> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  const out: Record<string, string> = {};
  for (const [k, x] of Object.entries(v)) {
    if (typeof x !== 'string') throw new MapperError(`${where}.${k}: not a string: ${JSON.stringify(x)}`);
    out[k] = x;
  }
  return out;
}

/** CloudFormation の値を SDK スキーマの型に写す（名前は同じ）。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) return stringMap(v, where);
    if (s === 0) {
      if (typeof v === 'string') return v;
      if (typeof v === 'number' || typeof v === 'boolean') return String(v);
      throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
    }
    if (s === 1) {
      if (typeof v === 'number') return v;
      if (typeof v === 'string' && /^-?\d+(\.\d+)?([eE][-+]?\d+)?$/.test(v)) return Number(v);
      throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
    }
    if (s === 2) {
      if (typeof v === 'boolean') return v;
      if (v === 'true' || v === 'false') return v === 'true';
      throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
    }
    if (s === 4) {
      // CloudFormation のハンドラが日時に読む。読めない文字列はハンドラの検査（API の入力にならない）
      if (typeof v !== 'string' || Number.isNaN(Date.parse(v))) throw new MapperError(`${where}: not a timestamp: ${JSON.stringify(v)}`);
      return new Date(v);
    }
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const i = names.indexOf(k);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[k] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) return stringMap(v, where);
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA = {
  target: (aasSdk as any)['RegisterScalableTargetRequest$'],
  scheduled: (aasSdk as any)['PutScheduledActionRequest$'],
  policy: (aasSdk as any)['PutScalingPolicyRequest$'],
};

// ---------------------------------------------------------------- mapper

export interface TargetCall {
  readonly logicalId: string;
  readonly input: Record<string, any>;
  /** PutScheduledAction の入力（ServiceNamespace / ResourceId / ScalableDimension 込み）。 */
  readonly scheduled: Record<string, any>[];
}

export interface PolicyCall {
  readonly logicalId: string;
  readonly input: Record<string, any>;
}

/** スケール対象として作るもの（ResourceId から）。 */
export type Prereq =
  | { readonly kind: 'ecs'; readonly n: number }
  | { readonly kind: 'dynamodb'; readonly table: string; readonly spec: Record<string, any> }
  | { readonly kind: 'lambda'; readonly fn: string; readonly qualifier: string }
  | { readonly kind: 'elasticache'; readonly group: string };

export interface AasApiInput {
  readonly targets: TargetCall[];
  readonly policies: PolicyCall[];
  readonly prereqs: Prereq[];
}

const TARGET_SCHEDULED = ['EndTime', 'ScalableTargetAction', 'Schedule', 'ScheduledActionName', 'StartTime', 'Timezone'];

export function mapTarget(props: unknown, logicalId: string, resources: Record<string, any> = {}): TargetCall {
  const where = `${logicalId}.Properties`;
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  const p = resolveValue(props, resources, where) as Record<string, any>;
  let tags: Record<string, string> | undefined;
  if ('Tags' in p) {
    if (!Array.isArray(p.Tags)) throw new MapperError(`${where}.Tags: not a list`);
    tags = {};
    for (const [i, t] of p.Tags.entries()) {
      if (!isObj(t) || Object.keys(t).some((k) => k !== 'Key' && k !== 'Value')) throw new MapperError(`${where}.Tags[${i}]: not a Key/Value pair`);
      if (typeof t.Key !== 'string' || typeof t.Value !== 'string') throw new MapperError(`${where}.Tags[${i}]: Key/Value not strings`);
      tags[t.Key] = t.Value;
    }
    delete p.Tags;
  }
  const actions = p.ScheduledActions;
  delete p.ScheduledActions;
  const input = toShape(p, SCHEMA.target, where) as Record<string, any>;
  if (tags) input.Tags = tags;
  const scheduled: Record<string, any>[] = [];
  if (actions !== undefined) {
    if (!Array.isArray(actions)) throw new MapperError(`${where}.ScheduledActions: not a list`);
    for (const [i, a] of actions.entries()) {
      const w = `${where}.ScheduledActions[${i}]`;
      if (!isObj(a)) throw new MapperError(`${w}: not an object`);
      const unknown = Object.keys(a).filter((k) => !TARGET_SCHEDULED.includes(k));
      if (unknown.length) throw new MapperError(`unhandled fields in ${w}: ${unknown.sort().join(', ')}`);
      const s = toShape(a, SCHEMA.scheduled, w) as Record<string, any>;
      scheduled.push({ ServiceNamespace: input.ServiceNamespace, ResourceId: input.ResourceId, ScalableDimension: input.ScalableDimension, ...s });
    }
  }
  return { logicalId, input, scheduled };
}

export function mapPolicy(props: unknown, logicalId: string, resources: Record<string, any> = {}): PolicyCall {
  const where = `${logicalId}.Properties`;
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  const p = resolveValue(props, resources, where) as Record<string, any>;
  const direct = ['ResourceId', 'ScalableDimension', 'ServiceNamespace'].filter((k) => k in p);
  if ('ScalingTargetId' in p) {
    // CloudFormation のハンドラの検査（どちらか一方）
    if (direct.length) throw new MapperError(`${where}: ScalingTargetId together with ${direct.join(', ')}`);
    const id = p.ScalingTargetId;
    const parts = typeof id === 'string' ? id.split('|') : [];
    if (parts.length !== 3) throw new MapperError(`${where}.ScalingTargetId: not "<ResourceId>|<ScalableDimension>|<ServiceNamespace>": ${JSON.stringify(id)}`);
    delete p.ScalingTargetId;
    [p.ResourceId, p.ScalableDimension, p.ServiceNamespace] = parts;
  } else if (direct.length !== 3) {
    throw new MapperError(`${where}: neither ScalingTargetId nor ResourceId, ScalableDimension and ServiceNamespace`);
  }
  return { logicalId, input: toShape(p, SCHEMA.policy, where) as Record<string, any> };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];
const TABLE_SPEC = ['AttributeDefinitions', 'KeySchema', 'BillingMode', 'ProvisionedThroughput', 'GlobalSecondaryIndexes'];

/** ResourceId から作る対象。テンプレートの同名テーブルがあればその定義で。 */
export function prereqOf(resourceId: unknown, resources: Record<string, any>): Prereq | undefined {
  if (typeof resourceId !== 'string') return undefined;
  let m = ECS_ID.exec(resourceId);
  if (m) return { kind: 'ecs', n: 0 };
  m = /^table\/([^/]+)(?:\/index\/([^/]+))?$/.exec(resourceId);
  if (m) {
    const [, table, index] = m;
    const def = Object.values<any>(resources).find((r) => r?.Type === 'AWS::DynamoDB::Table' && r?.Properties?.TableName === table);
    let spec: Record<string, any>;
    if (def) {
      spec = {};
      for (const k of TABLE_SPEC) if (def.Properties[k] !== undefined) spec[k] = clone(def.Properties[k]);
      if (spec.BillingMode === undefined && spec.ProvisionedThroughput !== undefined) spec.BillingMode = 'PROVISIONED';
    } else {
      spec = {
        AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }, ...(index ? [{ AttributeName: 'gk', AttributeType: 'S' }] : [])],
        KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
        BillingMode: 'PROVISIONED',
        ProvisionedThroughput: { ReadCapacityUnits: 1, WriteCapacityUnits: 1 },
        ...(index ? {
          GlobalSecondaryIndexes: [{
            IndexName: index, KeySchema: [{ AttributeName: 'gk', KeyType: 'HASH' }], Projection: { ProjectionType: 'ALL' },
            ProvisionedThroughput: { ReadCapacityUnits: 1, WriteCapacityUnits: 1 },
          }],
        } : {}),
      };
    }
    return { kind: 'dynamodb', table, spec };
  }
  m = /^function:([^:]+):([^:]+)$/.exec(resourceId);
  if (m) return { kind: 'lambda', fn: m[1], qualifier: m[2] };
  m = /^replication-group\/([^/]+)$/.exec(resourceId);
  if (m) return { kind: 'elasticache', group: m[1] };
  return undefined;
}

export function toApiInput(template: any): AasApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const targets: TargetCall[] = [];
  const policies: PolicyCall[] = [];
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    const type = String(r.Type);
    if (type === TARGET) targets.push(mapTarget(r.Properties ?? {}, id, resources));
    else if (type === POLICY) policies.push(mapPolicy(r.Properties ?? {}, id, resources));
    else if (!PREREQ_TYPES.has(type)) throw new MapperError(`${id}: resource type ${type} is not mapped`);
  }
  if (!targets.length && !policies.length) throw new MapperError('no AWS::ApplicationAutoScaling resource');
  const prereqs: Prereq[] = [];
  const seen = new Set<string>();
  const ecs = ecsIds([...targets, ...policies].map((x) => x.input.ResourceId));
  for (const x of [...targets, ...policies]) {
    let pr = prereqOf(x.input.ResourceId, resources);
    if (pr?.kind === 'ecs') pr = { kind: 'ecs', n: ecs.indexOf(x.input.ResourceId) + 1 };
    const key = JSON.stringify(pr);
    if (pr && !seen.has(key)) { seen.add(key); prereqs.push(pr); }
  }
  return { targets, policies, prereqs };
}

const ECS_ID = /^service\/[^/]+\/[^/]+$/;
/** テンプレートに出てくる ECS の ResourceId（出てきた順、重複なし）。 */
export function ecsIds(resourceIds: unknown[]): string[] {
  return [...new Set(resourceIds.filter((r): r is string => typeof r === 'string' && ECS_ID.test(r)))];
}
export const ecsService = (n: number) => `cdkpf-aas-svc-${n}`;

/** ECS の ResourceId を共有クラスターの使い回しのサービスに（送る直前）。 */
export function emulatorResourceId(resourceId: unknown, ecs: string[]): unknown {
  if (typeof resourceId !== 'string' || !ECS_ID.test(resourceId)) return resourceId;
  return `service/${SHARED_CLUSTER}/${ecsService(ecs.indexOf(resourceId) + 1)}`;
}

// ---------------------------------------------------------------- emulator call

interface Clients {
  readonly aas: ApplicationAutoScalingClient;
  readonly ecs: ECSClient;
  readonly ddb: DynamoDBClient;
  readonly lambda: LambdaClient;
  readonly iam: IAMClient;
  readonly ec: ElastiCacheClient;
  /** 作った対象（キー -> 作成の約束）。 */
  readonly made: Map<string, Promise<void>>;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const mk = <T extends { middlewareStack: any }>(x: T): T => { localOnly(x, host); return x; };
    c = {
      aas: mk(new ApplicationAutoScalingClient(clientConfig(conn))),
      ecs: mk(new ECSClient(clientConfig(conn))),
      ddb: mk(new DynamoDBClient(clientConfig(conn))),
      lambda: mk(new LambdaClient(clientConfig(conn))),
      iam: mk(new IAMClient(clientConfig(conn))),
      ec: mk(new ElastiCacheClient(clientConfig(conn))),
      made: new Map(),
    };
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const exists = (e: any) => /already exist|AlreadyExists|ResourceInUse|ResourceConflict|in use/i.test(String(e?.name ?? '') + String(e?.message ?? ''));

/** 1 回だけ作る（失敗したら次の呼び出しでやり直す）。 */
function once(cs: Clients, key: string, make: () => Promise<void>): Promise<void> {
  let p = cs.made.get(key);
  if (!p) {
    p = make();
    cs.made.set(key, p);
    p.catch(() => cs.made.delete(key));
  }
  return p;
}

async function ensureEcsBase(cs: Clients): Promise<void> {
  return once(cs, 'ecs-base', async () => {
    await cs.ecs.send(new CreateClusterCommand({ clusterName: SHARED_CLUSTER }));
    await cs.ecs.send(new RegisterTaskDefinitionCommand({
      family: 'cdkpf-aas', containerDefinitions: [{ name: 'app', image: 'busybox', memory: 128, essential: true }],
    }));
  });
}

async function ensureRole(cs: Clients): Promise<string> {
  await once(cs, 'role', async () => {
    await cs.iam.send(new CreateRoleCommand({
      RoleName: 'cdkpf-aas-lambda',
      AssumeRolePolicyDocument: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] }),
    })).catch(async (e) => { if (!exists(e)) throw e; await cs.iam.send(new GetRoleCommand({ RoleName: 'cdkpf-aas-lambda' })); });
  });
  return `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-aas-lambda`;
}

async function ensurePrereq(cs: Clients, pr: Prereq): Promise<void> {
  switch (pr.kind) {
    case 'ecs':
      await ensureEcsBase(cs);
      return once(cs, `ecs:${pr.n}`, async () => {
        // 前の sweep のプロセスが同じエミュレータに作ったものは使い回す（作り直すと「not idempotent」で落ちる）
        const d = await cs.ecs.send(new DescribeServicesCommand({ cluster: SHARED_CLUSTER, services: [ecsService(pr.n)] }));
        if (d.services?.[0]?.status === 'ACTIVE') return;
        await cs.ecs.send(new CreateServiceCommand({
          cluster: SHARED_CLUSTER, serviceName: ecsService(pr.n), taskDefinition: 'cdkpf-aas', desiredCount: 0, launchType: 'EC2',
        }));
      });
    case 'dynamodb': {
      const key = `ddb:${pr.table}`;
      const want = JSON.stringify(canonicalJson(pr.spec));
      const prev = cs.made.get(key) as (Promise<void> & { spec?: string }) | undefined;
      if (prev && prev.spec !== want) {
        // 同じ名前で定義の違うテーブル: 作り直す
        cs.made.delete(key);
        await prev.catch(() => undefined);
        await cs.ddb.send(new DeleteTableCommand({ TableName: pr.table })).catch(() => undefined);
        for (let i = 0; i < 50; i++) {
          const gone = await cs.ddb.send(new DescribeTableCommand({ TableName: pr.table })).then(() => false, () => true);
          if (gone) break;
          await sleep(100);
        }
      }
      const p = once(cs, key, async () => {
        await cs.ddb.send(new CreateTableCommand({ TableName: pr.table, ...(pr.spec as any) })).catch((e) => { if (!exists(e)) throw e; });
        for (let i = 0; i < 100; i++) {
          const st = (await cs.ddb.send(new DescribeTableCommand({ TableName: pr.table }))).Table?.TableStatus;
          if (st === 'ACTIVE') return;
          await sleep(100);
        }
      }) as Promise<void> & { spec?: string };
      p.spec = want;
      return p;
    }
    case 'lambda': {
      const role = await ensureRole(cs);
      await once(cs, `fn:${pr.fn}`, async () => {
        await cs.lambda.send(new CreateFunctionCommand({
          FunctionName: pr.fn, Runtime: 'python3.13', Handler: 'index.handler', Role: role,
          Code: { ZipFile: zipOne('index.py', 'def handler(event, context):\n    return 0\n') },
        })).catch((e) => { if (!exists(e)) throw e; });
        for (let i = 0; i < 100; i++) {
          const st = (await cs.lambda.send(new GetFunctionConfigurationCommand({ FunctionName: pr.fn }))).State;
          if (st === 'Active') break;
          if (st === 'Failed') throw new Error(`function ${pr.fn} Failed`);
          await sleep(100);
        }
        await cs.lambda.send(new PublishVersionCommand({ FunctionName: pr.fn }));
      });
      if (pr.qualifier === '$LATEST' || /^\d+$/.test(pr.qualifier)) return undefined;
      return once(cs, `alias:${pr.fn}:${pr.qualifier}`, async () => {
        await cs.lambda.send(new CreateAliasCommand({ FunctionName: pr.fn, Name: pr.qualifier, FunctionVersion: '1' })).catch(async (e) => {
          if (!exists(e)) throw e;
          await cs.lambda.send(new GetAliasCommand({ FunctionName: pr.fn, Name: pr.qualifier }));
        });
      });
    }
    case 'elasticache':
      return once(cs, `ec:${pr.group}`, async () => {
        await cs.ec.send(new CreateReplicationGroupCommand({
          ReplicationGroupId: pr.group, ReplicationGroupDescription: 'cdkpf', Engine: 'redis', CacheNodeType: 'cache.t3.micro',
          NumNodeGroups: 1, ReplicasPerNodeGroup: 1,
        })).catch(async (e) => {
          if (!exists(e)) throw e;
          await cs.ec.send(new DescribeReplicationGroupsCommand({ ReplicationGroupId: pr.group }));
        });
      });
  }
}

const NAMESPACES = ['ecs', 'elasticmapreduce', 'ec2', 'appstream', 'dynamodb', 'rds', 'sagemaker', 'custom-resource', 'comprehend', 'lambda', 'cassandra', 'kafka', 'elasticache', 'neptune', 'workspaces'];

/** 取りこぼし（前の呼び出しのターゲット・ポリシー・スケジュール）を消す。 */
async function wipe(c: ApplicationAutoScalingClient, namespaces: string[]): Promise<void> {
  for (const ns of namespaces) {
    if (!NAMESPACES.includes(ns)) continue;
    const pols = (await c.send(new DescribeScalingPoliciesCommand({ ServiceNamespace: ns as any })).catch(() => ({ ScalingPolicies: [] as any[] }))).ScalingPolicies ?? [];
    for (const p of pols) {
      await c.send(new DeleteScalingPolicyCommand({ PolicyName: p.PolicyName!, ServiceNamespace: p.ServiceNamespace!, ResourceId: p.ResourceId!, ScalableDimension: p.ScalableDimension! })).catch(() => undefined);
    }
    const acts = (await c.send(new DescribeScheduledActionsCommand({ ServiceNamespace: ns as any })).catch(() => ({ ScheduledActions: [] as any[] }))).ScheduledActions ?? [];
    for (const a of acts) {
      await c.send(new DeleteScheduledActionCommand({ ScheduledActionName: a.ScheduledActionName!, ServiceNamespace: a.ServiceNamespace!, ResourceId: a.ResourceId!, ScalableDimension: a.ScalableDimension! })).catch(() => undefined);
    }
    const ts = (await c.send(new DescribeScalableTargetsCommand({ ServiceNamespace: ns as any })).catch(() => ({ ScalableTargets: [] as any[] }))).ScalableTargets ?? [];
    for (const t of ts) {
      await c.send(new DeregisterScalableTargetCommand({ ServiceNamespace: t.ServiceNamespace!, ResourceId: t.ResourceId!, ScalableDimension: t.ScalableDimension! })).catch(() => undefined);
    }
  }
}

/** 往復比較用: Describe に出ない（RoleARN は SLR に置き換わる、Tags は別 API）項目を外す。 */
export function targetView(input: Record<string, any>): Record<string, any> {
  const v = clone(input);
  delete v.RoleARN;
  delete v.Tags;
  return v;
}

/** エミュレータが「スケール対象が無い」と答えた（前提を作れなかった ResourceId）。 */
const TARGET_MISSING = /does ?n[o']t exist|Cannot find alias|not found/i;

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: AasApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.aas;
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    if (TARGET_MISSING.test(se.message) && se.code !== 'ObjectNotFoundException') return { outcome: 'inconclusive', stage: 'target', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  for (const pr of input.prereqs) {
    try {
      await ensurePrereq(cs, pr);
    } catch (e) {
      return fail(`prereq ${pr.kind}`, e);
    }
  }
  const namespaces = [...new Set([...input.targets, ...input.policies].map((x) => String(x.input.ServiceNamespace)))];
  try {
    await wipe(c, namespaces);
  } catch (e) {
    return fail('wipe', e);
  }
  const ecs = ecsIds([...input.targets, ...input.policies].map((x) => x.input.ResourceId));
  const withEmuId = <T extends Record<string, any>>(x: T): T => ({ ...x, ResourceId: emulatorResourceId(x.ResourceId, ecs) });
  const targets = input.targets.map((t) => ({ ...t, input: withEmuId(t.input), scheduled: t.scheduled.map(withEmuId) }));
  const policies = input.policies.map((p) => ({ ...p, input: withEmuId(p.input) }));
  try {
    for (const t of targets) {
      try {
        await c.send(new RegisterScalableTargetCommand(t.input as any));
      } catch (e) {
        return reject(e, `register ${t.logicalId}`);
      }
      for (const s of t.scheduled) {
        try {
          await c.send(new PutScheduledActionCommand(s as any));
        } catch (e) {
          return reject(e, `scheduled ${t.logicalId}`);
        }
      }
    }
    for (const p of policies) {
      try {
        await c.send(new PutScalingPolicyCommand(p.input as any));
      } catch (e) {
        return reject(e, `policy ${p.logicalId}`);
      }
    }
    const mismatches: string[] = [];
    try {
      for (const t of targets) {
        const got = (await c.send(new DescribeScalableTargetsCommand({
          ServiceNamespace: t.input.ServiceNamespace, ResourceIds: [t.input.ResourceId], ScalableDimension: t.input.ScalableDimension,
        }))).ScalableTargets?.[0];
        if (!got) { mismatches.push(`${t.logicalId}: not in DescribeScalableTargets`); continue; }
        mismatches.push(...subsetMismatches(canonicalJson(targetView(t.input)), canonicalJson(got), `${t.logicalId}.`));
        if (t.scheduled.length) {
          const acts = (await c.send(new DescribeScheduledActionsCommand({
            ServiceNamespace: t.input.ServiceNamespace, ResourceId: t.input.ResourceId, ScalableDimension: t.input.ScalableDimension,
          }))).ScheduledActions ?? [];
          for (const s of t.scheduled) {
            const a = acts.find((x) => x.ScheduledActionName === s.ScheduledActionName);
            if (!a) { mismatches.push(`${t.logicalId}.${s.ScheduledActionName}: not in DescribeScheduledActions`); continue; }
            mismatches.push(...subsetMismatches(canonicalJson(s), canonicalJson(a), `${t.logicalId}.${s.ScheduledActionName}.`));
          }
        }
      }
      for (const p of policies) {
        const got = (await c.send(new DescribeScalingPoliciesCommand({
          ServiceNamespace: p.input.ServiceNamespace, ResourceId: p.input.ResourceId, ScalableDimension: p.input.ScalableDimension, PolicyNames: [p.input.PolicyName],
        }))).ScalingPolicies?.[0];
        if (!got) { mismatches.push(`${p.logicalId}: not in DescribeScalingPolicies`); continue; }
        mismatches.push(...subsetMismatches(canonicalJson(p.input), canonicalJson(got), `${p.logicalId}.`));
      }
    } catch (e) {
      return fail('get', e);
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    await wipe(c, namespaces).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

const isAas = (r: any) => r?.Type === TARGET || r?.Type === POLICY;

/** 変異の対象にするリソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => isAas(rs[x]));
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

const DIMENSIONS = [
  'ecs:service:DesiredCount', 'dynamodb:table:ReadCapacityUnits', 'dynamodb:table:WriteCapacityUnits', 'dynamodb:index:ReadCapacityUnits',
  'lambda:function:ProvisionedConcurrency', 'elasticache:replication-group:Replicas', 'elasticache:replication-group:NodeGroups',
  'elasticmapreduce:instancegroup:InstanceCount', 'rds:cluster:ReadReplicaCount', 'ecs:service:desiredcount',
];
const PREDEFINED = [
  'ECSServiceAverageCPUUtilization', 'ECSServiceAverageMemoryUtilization', 'ALBRequestCountPerTarget', 'DynamoDBReadCapacityUtilization',
  'DynamoDBWriteCapacityUtilization', 'LambdaProvisionedConcurrencyUtilization', 'ElastiCacheReplicaEngineCPUUtilization',
  'ElastiCachePrimaryEngineCPUUtilization', 'ElastiCacheDatabaseMemoryUsageCountedForEvictPercentage', 'RDSReaderAverageCPUUtilization',
  'ECSServiceCPUUtilization', 'ecsserviceaveragecpuutilization',
];
const PAIRS = ['ECSServiceCPUUtilization', 'ECSServiceMemoryUtilization', 'ALBRequestCount', 'DynamoDBReadCapacityUtilization', 'ECSServiceAverageCPUUtilization'];

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  ServiceNamespace: ['ecs', 'dynamodb', 'lambda', 'elasticache', 'elasticmapreduce', 'rds', 'custom-resource', 'ECS', 'foo'],
  ScalableDimension: DIMENSIONS,
  PolicyType: ['StepScaling', 'TargetTrackingScaling', 'PredictiveScaling', 'stepscaling'],
  AdjustmentType: ['ChangeInCapacity', 'PercentChangeInCapacity', 'ExactCapacity', 'changeincapacity'],
  MetricAggregationType: ['Average', 'Minimum', 'Maximum', 'Sum'],
  PredefinedMetricType: [...PREDEFINED, ...PAIRS],
  Mode: ['ForecastOnly', 'ForecastAndScale', 'forecastonly'],
  MaxCapacityBreachBehavior: ['HonorMaxCapacity', 'IncreaseMaxCapacity', 'honormaxcapacity'],
  Statistic: ['Average', 'Minimum', 'Maximum', 'SampleCount', 'Sum', 'p99'],
  Stat: ['Average', 'Sum', 'p99', 'avg'],
  Unit: ['Percent', 'Count', 'Seconds', 'percent'],
  Timezone: ['UTC', 'Asia/Tokyo', 'America/New_York', 'Etc/GMT+9', 'JST', 'EST', 'utc', 'Asia/Nowhere', ''],
};
/** 数値の項目ごとの境界。 */
const BOUNDS: Record<string, number[]> = {
  MinCapacity: [-1, 0, 1, 2147483647],
  MaxCapacity: [-1, 0, 1, 5, 6, 2147483647],
  TargetValue: [-1, 0, 0.1, 9.9, 10, 90, 90.1, 100, 100.1],
  MaxCapacityBuffer: [-1, 0, 1, 100, 101],
  SchedulingBufferTime: [-1, 0, 3600, 3601],
  ScaleInCooldown: [-1, 0, 86400, 86401],
  ScaleOutCooldown: [-1, 0, 86400, 86401],
  Cooldown: [-1, 0, 86400, 86401],
  MinAdjustmentMagnitude: [-1, 0, 1],
  ScalingAdjustment: [-1, 0, 1],
  MetricIntervalLowerBound: [-1, 0, 1],
  MetricIntervalUpperBound: [-1, 0, 1],
};
const ROLLING = ['rate(1 minute)', 'rate(1 minutes)', 'rate(2 minutes)', 'rate(0 minutes)', 'rate(1 hour)', 'rate(2 hours)', 'rate(1 day)', 'rate(5 seconds)',
  'rate(1.5 minutes)', 'rate(-1 minutes)', 'rate(5 Minutes)'];
const CRONS = ['cron(0 0 * * ? *)', 'cron(0 0 ? * * *)', 'cron(0 0 * * * *)', 'cron(0 0 ? * ? *)', 'cron(0 0 * * ?)', 'cron(0 0 1 * MON *)', 'cron(0 0 ? * MON-FRI *)',
  'cron(60 0 * * ? *)', 'cron(0 24 * * ? *)', 'cron(0 0 32 * ? *)', 'cron(0 0 L * ? *)', 'cron(0 0 ? * 6#3 *)', 'cron(0/5 * * * ? *)', 'cron(* * * * ? *)'];
const ATS = ['at(2030-01-01T00:00:00)', 'at(2030-01-01T00:00)', 'at(2030-01-01 00:00:00)', 'at(2030-01-01T00:00:00Z)', 'at(2030-13-01T00:00:00)', 'at(2020-01-01T00:00:00)', 'at()'];
/** 文字列の項目ごとの代表（書式・範囲の両側）。 */
const STRINGS: Record<string, string[]> = {
  Schedule: [...ROLLING, ...CRONS, ...ATS, 'every 5 minutes', ''],
  ScheduledActionName: ['a', 'a-b_c.d', 'a b', ' a', 'a ', 'a:b', 'a/b', 'a|b', 'é', 'a'.repeat(256), 'a'.repeat(257), ''],
  PolicyName: ['a', 'a b', 'a:b', 'a/b', 'a|b', 'a'.repeat(256), 'a'.repeat(257), ''],
  StartTime: ['2030-01-01T00:00:00Z', '2031-01-01T00:00:00Z', '2020-01-01T00:00:00Z', '2030-01-01T00:00:00.000Z', '2030-01-01'],
  EndTime: ['2030-01-01T00:00:00Z', '2031-01-01T00:00:00Z', '2020-01-01T00:00:00Z', '2030-01-01T00:00:00.000Z', '2030-01-01'],
  ResourceLabel: [
    'app/cdkpf-alb/1234567890abcdef/targetgroup/cdkpf-tg/abcdef1234567890', 'app/a/1/targetgroup/b/2', 'targetgroup/cdkpf-tg/abcdef1234567890',
    'app/cdkpf-alb/1234567890abcdef', 'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/cdkpf-tg/abcdef1234567890', '',
  ],
  RoleARN: ['arn:aws:iam::123456789012:role/r', 'arn:aws:iam::123456789012:role/aws-service-role/x', 'r', ''],
  Expression: ['m1', 'm1 * 2', 'SUM(m1)', '', 'm1 +'],
  Id: ['m1', 'M1', '1m', 'm-1', ''],
};

/** ResourceId の形（同じ名前で前置詞を外す・取り替える）。 */
function resourceIdShapes(v: string): string[] {
  const out = new Set<string>();
  const tail = v.replace(/^(service|table|replication-group|instancegroup|cluster|endpoint|keyspace)\//, '').replace(/^function:/, '');
  out.add(tail);
  for (const pre of ['service/', 'table/', 'replication-group/', 'function:', 'Service/', 'table/x/index/']) out.add(pre + tail);
  out.add(`${v}/`);
  out.add(`/${v}`);
  out.add(`${v}/index/gsi`);
  out.add('');
  out.delete(v);
  return [...out];
}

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
    if (typeof v === 'number') for (const n of numberSamples(v, key)) yield ['number', setAt(base, at, n)];
    if (key === 'ResourceId' && typeof v === 'string') {
      for (const s of resourceIdShapes(v)) yield ['resource-id', setAt(base, at, s)];
      continue;
    }
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const strs = STRINGS[key];
    if (strs) for (const e of strs) if (e !== v) yield ['format', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && !strs) yield ['empty-string', setAt(base, at, '')];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
  }
}

const STEP = { AdjustmentType: 'ChangeInCapacity', StepAdjustments: [{ MetricIntervalLowerBound: 0, ScalingAdjustment: 1 }] };
const TT = { TargetValue: 50, PredefinedMetricSpecification: { PredefinedMetricType: 'ECSServiceAverageCPUUtilization' } };
const PRED = { MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ECSServiceCPUUtilization' } }] };
const CUSTOM = { MetricName: 'CPUUtilization', Namespace: 'AWS/ECS', Statistic: 'Average' };

/** 項目を足す（書かれていない側）。 */
const TARGET_ADDS: [Path, unknown[]][] = [
  [['RoleARN'], ['arn:aws:iam::123456789012:role/cdkpf-aas']],
  [['SuspendedState'], [{ DynamicScalingInSuspended: true }, {}]],
  [['Tags'], [[{ Key: 'k', Value: 'v' }], []]],
  [['ScheduledActions'], [
    [{ ScheduledActionName: 'a1', Schedule: 'rate(5 minutes)', ScalableTargetAction: { MinCapacity: 1, MaxCapacity: 1 } }],
    [{ ScheduledActionName: 'a1', Schedule: 'cron(0 0 * * ? *)', ScalableTargetAction: { MinCapacity: 1 } }],
    [{ ScheduledActionName: 'a1', Schedule: 'at(2030-01-01T00:00:00)', ScalableTargetAction: {} }],
    [{ ScheduledActionName: 'a1', Schedule: 'rate(5 minutes)' }],
    [{ ScheduledActionName: 'a1', Schedule: 'rate(5 minutes)', ScalableTargetAction: { MinCapacity: 1 }, StartTime: '2030-01-01T00:00:00Z', EndTime: '2030-01-01T00:00:00Z' }],
    [{ ScheduledActionName: 'a1', Schedule: 'rate(5 minutes)', ScalableTargetAction: { MinCapacity: 1 }, Timezone: 'Asia/Tokyo' }],
  ]],
];
const POLICY_ADDS: [Path, unknown[]][] = [
  [['StepScalingPolicyConfiguration'], [STEP]],
  [['TargetTrackingScalingPolicyConfiguration'], [TT]],
  [['PredictiveScalingPolicyConfiguration'], [PRED]],
  [['StepScalingPolicyConfiguration', 'MinAdjustmentMagnitude'], [1]],
  [['StepScalingPolicyConfiguration', 'Cooldown'], [60]],
  [['StepScalingPolicyConfiguration', 'MetricAggregationType'], ['Average']],
  [['TargetTrackingScalingPolicyConfiguration', 'CustomizedMetricSpecification'], [CUSTOM, { Metrics: [{ Id: 'm1', Expression: 'm1', ReturnData: true }] }]],
  [['TargetTrackingScalingPolicyConfiguration', 'PredefinedMetricSpecification', 'ResourceLabel'], ['app/cdkpf-alb/1234567890abcdef/targetgroup/cdkpf-tg/abcdef1234567890']],
  [['TargetTrackingScalingPolicyConfiguration', 'DisableScaleIn'], [true]],
  [['TargetTrackingScalingPolicyConfiguration', 'ScaleInCooldown'], [0, 60]],
  [['PredictiveScalingPolicyConfiguration', 'MaxCapacityBreachBehavior'], ['HonorMaxCapacity', 'IncreaseMaxCapacity']],
  [['PredictiveScalingPolicyConfiguration', 'MaxCapacityBuffer'], [0, 10]],
  [['PredictiveScalingPolicyConfiguration', 'Mode'], ['ForecastOnly', 'ForecastAndScale']],
  [['PredictiveScalingPolicyConfiguration', 'SchedulingBufferTime'], [0, 300]],
];

function* gAdds(type: string, base: P): Gen {
  for (const [at, vals] of type === TARGET ? TARGET_ADDS : POLICY_ADDS) {
    if (getAt(base, at) !== undefined) continue;
    // 入れ子の追加は親があるときだけ（無い親を作ると別の変異になる）
    if (at.length > 1 && getAt(base, at.slice(0, -1)) === undefined) continue;
    for (const v of vals) yield ['add', setAt(base, at, v)];
  }
}

function* gDuplicates(base: P): Gen {
  for (const [at, v] of nodes(base)) {
    if (!Array.isArray(v) || !v.length) continue;
    yield ['duplication', setAt(base, at, [...v, v[0]])];
  }
}

/** ステップ調整の区間（重なり・隙間・null の数・上下の順）。 */
function* gSteps(base: P): Gen {
  const at = ['StepScalingPolicyConfiguration', 'StepAdjustments'];
  if (!Array.isArray(getAt(base, at))) return;
  const S = (lo: number | undefined, hi: number | undefined, adj = 1) => ({
    ...(lo === undefined ? {} : { MetricIntervalLowerBound: lo }), ...(hi === undefined ? {} : { MetricIntervalUpperBound: hi }), ScalingAdjustment: adj,
  });
  const sets: P[][] = [
    [S(0, undefined)], [S(undefined, 0)], [S(undefined, undefined)], [S(0, 10), S(10, undefined)], [S(0, 10), S(11, undefined)], [S(0, 10), S(9, undefined)],
    [S(0, 10)], [S(-10, 0)], [S(undefined, 0, -1), S(0, undefined)], [S(undefined, 0), S(undefined, 10)], [S(0, undefined), S(10, undefined)],
    [S(10, 0)], [S(5, 5)], [S(-10, 0, -1), S(0, undefined)], [S(undefined, -10, -1), S(-10, 0, -1), S(0, undefined)], [],
    [S(0, undefined, 0)], [S(0, undefined, -1)],
  ];
  for (const s of sets) yield ['steps', setAt(base, at, s)];
}

/** 予測スケーリングのメトリクス指定の組み合わせ。 */
function* gPredictive(base: P): Gen {
  const at = ['PredictiveScalingPolicyConfiguration', 'MetricSpecifications'];
  if (!Array.isArray(getAt(base, at))) return;
  const pair = { PredefinedMetricPairSpecification: { PredefinedMetricType: 'ECSServiceCPUUtilization' } };
  const scale = { PredefinedScalingMetricSpecification: { PredefinedMetricType: 'ECSServiceAverageCPUUtilization' } };
  const load = { PredefinedLoadMetricSpecification: { PredefinedMetricType: 'ECSServiceTotalCPUUtilization' } };
  const sets: P[][] = [
    [{ TargetValue: 50, ...pair }], [{ TargetValue: 50, ...scale, ...load }], [{ TargetValue: 50, ...scale }], [{ TargetValue: 50, ...load }],
    [{ TargetValue: 50, ...pair, ...scale }], [{ TargetValue: 50, ...pair, ...load }], [{ TargetValue: 50 }], [{ ...pair }], [],
    [{ TargetValue: 50, ...pair }, { TargetValue: 60, ...pair }],
  ];
  for (const s of sets) yield ['predictive', setAt(base, at, s)];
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

export const applicationautoscaling: ApiFamily = {
  name: 'applicationautoscaling',
  resourceTypes: [TARGET, POLICY],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-appautoscaling-')).sort(),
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
      const type = pass.Resources[id].Type;
      const base = clone(propsAt(pass, id));
      for (const g of [gSteps, gPredictive, gValues, gOmission, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gAdds(type, base)) yield [k, withProps(pass, id, p)];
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
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => isAas(rs[x])).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
