/**
 * emulator-sweep の EC2 Auto Scaling ファミリー:
 *   AWS::AutoScaling::AutoScalingGroup -> CreateAutoScalingGroup（+ NotificationConfigurations / NotificationConfiguration の 1 件ごとに
 *                                         PutNotificationConfiguration、MetricsCollection の 1 件ごとに EnableMetricsCollection）
 *   AWS::AutoScaling::ScalingPolicy    -> PutScalingPolicy
 *   AWS::AutoScaling::ScheduledAction  -> PutScheduledUpdateGroupAction
 *   AWS::AutoScaling::LifecycleHook    -> PutLifecycleHook
 *   AWS::AutoScaling::WarmPool         -> PutWarmPool
 * 読み戻しは DescribeAutoScalingGroups / DescribeNotificationConfigurations / DescribeLifecycleHooks / DescribePolicies /
 * DescribeScheduledActions / DescribeWarmPool。後片付けは DeleteAutoScalingGroup（ForceDelete: ポリシー・フック・予定・
 * ウォームプールも消える）と前提リソースの削除。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを依存順（DependsOn と Ref / GetAtt / Fn::Sub の ${X}、
 * 同順位は論理 ID 順）に 1 つずつ API に写して送り、Auto Scaling のどれか 1 つの呼び出しが拒否されればスタックと同じく拒否とする。
 * 前提のリソースはテンプレートのとおりに先に作り、その失敗は inconclusive:
 *   AWS::EC2::LaunchTemplate -> CreateLaunchTemplate（名前が無ければ生成。`{{resolve:ssm:/aws/service/...}}` の公開パラメータは
 *                               エミュレータの SSM で引く。エミュレータは AL2023 の公開パラメータを持っている、実測）
 *   AWS::EC2::VPC / Subnet   -> CreateVpc（+ EnableDnsSupport / EnableDnsHostnames は ModifyVpcAttribute）/ CreateSubnet
 *   AWS::SNS::Topic / AWS::SQS::Queue -> CreateTopic / CreateQueue（名前は呼び出しごとに乱数を足す。SQS は消した名前を 60 秒拒む）
 *   AWS::IAM::Role           -> CreateRole + PutRolePolicy + AttachRolePolicy（エミュレータの PutLifecycleHook はロールの
 *                               sns:Publish を見て試験メッセージを送る、実測）
 *   AWS::Lambda::Function / Permission -> CreateFunction（インラインの ZipFile を 1 ファイルの zip に）/ AddPermission
 *   AWS::ElasticLoadBalancingV2::TargetGroup -> CreateTargetGroup + ModifyTargetGroupAttributes
 * AWS::AutoScaling::LaunchConfiguration は MapperError: エミュレータ 1.0.1111 の CreateLaunchConfiguration は
 * `UnsupportedOperation: The Launch Configuration creation operation is not available in your account`（2026-12-10 実測。
 * 2024-10 以降に作られた本物のアカウントと同じ答え）で、受理も拒否も測れない。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-auto-scaling の *Type$ スキーマ、@aws-sdk/client-ec2 の RequestLaunchTemplateData$）を
 * たどって写す。Auto Scaling と EC2 の API の名前は CloudFormation と同じ PascalCase で、違いは CloudFormation のレジストリスキーマと
 * SDK のモデルを機械的に突き合わせて見つけた次のものだけ（2026-12-10、client-auto-scaling / client-ec2 3.1188.0）:
 *   AutoScalingGroup.Cooldown -> DefaultCooldown、VPCZoneIdentifier（リスト）-> カンマ区切りの文字列、
 *   NotificationConfigurations / NotificationConfiguration / MetricsCollection -> 別の呼び出し（上）、
 *   ScalingPolicy.PolicyName / ScheduledAction.ScheduledActionName は CloudFormation では読み取り専用（生成して送る）。
 * API にしか無い項目（DefaultCooldown、Operator、Tag.ResourceId、MinAdjustmentStep、Enabled、Time、起動テンプレートの
 * ElasticGpuSpecifications など）と、モデルに無い項目は MapperError。数値と真偽値は CloudFormation と同じく文字列でも受け、
 * API の型に直す。日時（StartTime / EndTime）は入力では ISO 文字列のまま持ち、送る直前に Date にする。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency、client-ec2 / client-lambda / client-sts は bundledDeps）
/* eslint-disable import/no-extraneous-dependencies */
import * as asg from '@aws-sdk/client-auto-scaling';
import * as ec2 from '@aws-sdk/client-ec2';
import * as elb from '@aws-sdk/client-elastic-load-balancing-v2';
import {
  AttachRolePolicyCommand, CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, DetachRolePolicyCommand, IAMClient, PutRolePolicyCommand,
} from '@aws-sdk/client-iam';
import { AddPermissionCommand, CreateFunctionCommand, DeleteFunctionCommand, GetFunctionConfigurationCommand, LambdaClient } from '@aws-sdk/client-lambda';
import { CreateTopicCommand, DeleteTopicCommand, SNSClient } from '@aws-sdk/client-sns';
import { CreateQueueCommand, DeleteQueueCommand, GetQueueAttributesCommand, SQSClient } from '@aws-sdk/client-sqs';
import { GetParameterCommand, SSMClient } from '@aws-sdk/client-ssm';
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
/* eslint-enable import/no-extraneous-dependencies */
import * as fs from 'fs';
import * as path from 'path';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- constants

const AS = 'AWS::AutoScaling::';
export const ASG = `${AS}AutoScalingGroup`;
export const POLICY = `${AS}ScalingPolicy`;
export const SCHED = `${AS}ScheduledAction`;
export const HOOK = `${AS}LifecycleHook`;
export const WP = `${AS}WarmPool`;
const LC = `${AS}LaunchConfiguration`;
export const LT = 'AWS::EC2::LaunchTemplate';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const TOPIC = 'AWS::SNS::Topic';
const QUEUE = 'AWS::SQS::Queue';
const ROLE = 'AWS::IAM::Role';
const FN = 'AWS::Lambda::Function';
const PERM = 'AWS::Lambda::Permission';
const TG = 'AWS::ElasticLoadBalancingV2::TargetGroup';
export const JUDGED = [ASG, POLICY, SCHED, HOOK, WP];
const PREREQ = [LT, VPC, SUBNET, TOPIC, QUEUE, ROLE, FN, PERM, TG];
const TYPES = [...JUDGED, ...PREREQ];
const AZS = ['a', 'b', 'c', 'd', 'e', 'f'];

/** 呼び出し時に置き換える占位（toApiInput は接続を持たないので、アカウントや作ったリソースの ID はここで止めておく）。 */
export const TOKEN = {
  account: '<<account>>',
  region: '<<region>>',
  stack: '<<stack>>',
  ref: (id: string) => `<<ref:${id}>>`,
  att: (id: string, attr: string) => `<<att:${id}.${attr}>>`,
  name: (id: string) => `<<name:${id}>>`,
  ssm: (p: string) => `<<ssm:${p}>>`,
};
const TOKEN_RE = /<<(account|region|stack|ref|att|name|ssm):?([^>]*)>>/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

type Resources = Record<string, any>;

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::Region': TOKEN.region,
  'AWS::AccountId': TOKEN.account,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': TOKEN.stack,
};

/** GetAtt で写せる属性（リソースタイプ -> 属性）。 */
const ATTRS: Record<string, readonly string[]> = {
  [LT]: ['LaunchTemplateId', 'LatestVersionNumber', 'DefaultVersionNumber'],
  [VPC]: ['VpcId', 'CidrBlock'],
  [SUBNET]: ['SubnetId', 'AvailabilityZone'],
  [TOPIC]: ['TopicArn', 'TopicName'],
  [QUEUE]: ['Arn', 'QueueName', 'QueueUrl'],
  [ROLE]: ['Arn', 'RoleId'],
  [FN]: ['Arn'],
  [TG]: ['TargetGroupArn', 'TargetGroupName'],
  [POLICY]: ['Arn'],
};

function refToken(id: string, res: Resources, where: string): string {
  if (PSEUDO[id] !== undefined) return PSEUDO[id];
  const t = res[id]?.Type;
  if (!t) throw new MapperError(`${where}: Ref to ${id} (not a resource)`);
  if (t === PERM || t === HOOK || t === WP || t === SCHED) throw new MapperError(`${where}: Ref to ${id} (${t}) is not mapped`);
  return TOKEN.ref(id);
}

function attToken(id: string, attr: string, res: Resources, where: string): string {
  const t = res[id]?.Type;
  if (!t || !(ATTRS[t] ?? []).includes(attr)) throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} is not mapped`);
  return TOKEN.att(id, attr);
}

/** AWS が公開する SSM パラメータ（AMI など）だけを引く。ほかの動的参照はアカウントの状態なので写さない。 */
const PUBLIC_SSM = /^\{\{resolve:ssm:(\/aws\/service\/[^}:]+)\}\}$/;

function literal(v: string, where: string): string {
  const m = PUBLIC_SSM.exec(v);
  if (m) return TOKEN.ssm(m[1]);
  if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
  return v;
}

/** 文字列になる値: リテラル、擬似パラメータ、テンプレートのリソースへの Ref / GetAtt、Fn::Sub、Fn::Select [n, Fn::GetAZs]。 */
export function str(v: unknown, res: Resources, where: string): string {
  if (typeof v === 'string') return literal(v, where);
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
    const sel = v['Fn::Select'];
    if (Array.isArray(sel) && sel.length === 2 && isObj(sel[1]) && Object.keys(sel[1]).length === 1
      && (sel[1]['Fn::GetAZs'] === '' || (isObj(sel[1]['Fn::GetAZs']) && sel[1]['Fn::GetAZs'].Ref === 'AWS::Region'))) {
      const i = Number(sel[0]);
      if (Number.isInteger(i) && AZS[i]) return `${TOKEN.region}${AZS[i]}`;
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

/** CloudFormation の日時（ISO 8601 の文字列）。入力には文字列のまま入れ、送る直前に Date にする。 */
function timestamp(v: unknown, where: string): string {
  if (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(v) && !Number.isNaN(Date.parse(v))) return v;
  throw new MapperError(`${where}: not an ISO 8601 timestamp literal: ${JSON.stringify(v)}`);
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/**
 * API にしか無い項目（SDK の構造体名 -> 項目）。CloudFormation のレジストリスキーマ（aws-autoscaling-* / aws-ec2-launchtemplate）と
 * SDK のモデルを機械的に突き合わせて見つけたもの（2026-12-10、3.1188.0）。テンプレートに書かれていたら MapperError。
 */
export const API_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateAutoScalingGroupType: ['DefaultCooldown', 'Operator', 'NotificationConfigurations', 'MetricsCollection'],
  Tag: ['ResourceId', 'ResourceType'],
  PutScalingPolicyType: ['MinAdjustmentStep', 'Enabled', 'PolicyName'],
  PutScheduledUpdateGroupActionType: ['Time', 'ScheduledActionName'],
  RequestLaunchTemplateData: ['ElasticGpuSpecifications', 'ElasticInferenceAccelerators', 'Operator', 'SecondaryInterfaces'],
  LaunchTemplateEbsBlockDeviceRequest: ['MultiAvailabilityZoneConfiguration'],
  LaunchTemplatePlacementRequest: ['AvailabilityZoneId'],
  LaunchTemplatesMonitoringRequest: ['MetricCategoryIds'],
  InstanceRequirementsRequest: ['RequireEncryptionInTransit'],
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, res: Resources, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, res, `${where}[${i}]`));
    }
    if (s & 128) {
      if (!isObj(v)) throw new MapperError(`${where}: not a map`);
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s & ~128, res, `${where}.${k}`)]));
    }
    if (s === 0) return typeof v === 'number' || typeof v === 'boolean' ? String(v) : str(v, res, where);
    if (s === 1) return num(v, where);
    if (s === 2) return bool(v, where);
    if (s === 4 || s === 5 || s === 7) return timestamp(v, where);
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const forbidden = API_ONLY[s[2]] ?? [];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const i = names.indexOf(k);
      if (i < 0 || forbidden.includes(k)) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[k] = toShape(x, types[i], res, `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], res, `${where}[${i}]`));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA: Record<string, any> = {
  [ASG]: (asg as any)['CreateAutoScalingGroupType$'],
  [POLICY]: (asg as any)['PutScalingPolicyType$'],
  [SCHED]: (asg as any)['PutScheduledUpdateGroupActionType$'],
  [HOOK]: (asg as any)['PutLifecycleHookType$'],
  [WP]: (asg as any)['PutWarmPoolType$'],
};
const LT_DATA = (ec2 as any)['RequestLaunchTemplateData$'];
const LT_TAGSPEC = (ec2 as any)['LaunchTemplateTagSpecificationRequest$'];
const NOTIFICATION = { TopicARN: 0, NotificationTypes: 64 | 0 };

// ---------------------------------------------------------------- mapper

/** 送る順の 1 手。 */
export interface Step {
  readonly id: string;
  readonly type: string;
  /** Auto Scaling なら true。前提リソースの拒否は inconclusive にする。 */
  readonly judged: boolean;
  /** 主の呼び出しの入力（前提リソースではテンプレートの値を写したもの）。 */
  readonly input: Record<string, any>;
  /** AutoScalingGroup: PutNotificationConfiguration の入力（TopicARN, NotificationTypes）。 */
  readonly notifications?: { TopicARN: string; NotificationTypes: string[] }[];
  /** AutoScalingGroup: EnableMetricsCollection の入力（Granularity, Metrics）。 */
  readonly metrics?: { Granularity?: string; Metrics?: string[] }[];
}

function mapJudged(id: string, type: string, p: Record<string, any>, res: Resources): Step {
  const w = `${id}.Properties`;
  const rest = clone(p);
  const input: Record<string, any> = {};
  const extra: { -readonly [K in keyof Step]?: Step[K] } = {};
  if (type === ASG) {
    if (rest.Cooldown !== undefined) { input.DefaultCooldown = num(rest.Cooldown, `${w}.Cooldown`); delete rest.Cooldown; }
    if (rest.VPCZoneIdentifier !== undefined) {
      const l = rest.VPCZoneIdentifier;
      if (!Array.isArray(l)) throw new MapperError(`${w}.VPCZoneIdentifier: not a list`);
      input.VPCZoneIdentifier = l.map((x: unknown, i: number) => str(x, res, `${w}.VPCZoneIdentifier[${i}]`)).join(',');
      delete rest.VPCZoneIdentifier;
    }
    const notes: any[] = [];
    for (const k of ['NotificationConfigurations', 'NotificationConfiguration']) {
      if (rest[k] === undefined) continue;
      const l = k === 'NotificationConfiguration' ? [rest[k]] : rest[k];
      if (!Array.isArray(l)) throw new MapperError(`${w}.${k}: not a list`);
      for (const [i, n] of l.entries()) {
        const wi = `${w}.${k}[${i}]`;
        if (!isObj(n)) throw new MapperError(`${wi}: not an object`);
        only(n, ['TopicARN', 'NotificationTypes'], wi);
        const o: any = {};
        if (n.TopicARN !== undefined) o.TopicARN = str(n.TopicARN, res, `${wi}.TopicARN`);
        if (n.NotificationTypes !== undefined) o.NotificationTypes = toShape(n.NotificationTypes, NOTIFICATION.NotificationTypes, res, `${wi}.NotificationTypes`);
        notes.push(o);
      }
      delete rest[k];
    }
    if (notes.length || p.NotificationConfigurations !== undefined) extra.notifications = notes as any;
    if (rest.MetricsCollection !== undefined) {
      const l = rest.MetricsCollection;
      if (!Array.isArray(l)) throw new MapperError(`${w}.MetricsCollection: not a list`);
      extra.metrics = l.map((m: unknown, i: number) => {
        const wi = `${w}.MetricsCollection[${i}]`;
        if (!isObj(m)) throw new MapperError(`${wi}: not an object`);
        only(m, ['Granularity', 'Metrics'], wi);
        const o: any = {};
        if (m.Granularity !== undefined) o.Granularity = str(m.Granularity, res, `${wi}.Granularity`);
        if (m.Metrics !== undefined) o.Metrics = toShape(m.Metrics, 64 | 0, res, `${wi}.Metrics`);
        return o;
      });
      delete rest.MetricsCollection;
    }
    if (rest.AutoScalingGroupName === undefined) input.AutoScalingGroupName = TOKEN.name(id);
  }
  if (type === POLICY) input.PolicyName = TOKEN.name(id);
  if (type === SCHED) input.ScheduledActionName = TOKEN.name(id);
  if (type === HOOK && rest.LifecycleHookName === undefined) input.LifecycleHookName = TOKEN.name(id);
  Object.assign(input, toShape(rest, SCHEMA[type], res, w));
  return { id, type, judged: true, input, ...extra };
}

/** IAM のポリシー文書（JSON の値。中の Ref / GetAtt / Fn::Sub は文字列に解決する）。 */
function doc(v: unknown, res: Resources, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => doc(x, res, `${where}[${i}]`));
  if (isObj(v)) {
    const ks = Object.keys(v);
    if (ks.length === 1 && (ks[0] === 'Ref' || ks[0].startsWith('Fn::'))) return str(v, res, where);
    return Object.fromEntries(ks.map((k) => [k, doc(v[k], res, `${where}.${k}`)]));
  }
  if (typeof v === 'string') return literal(v, where);
  return v;
}

function mapPrereq(id: string, type: string, p: Record<string, any>, res: Resources): Step {
  const w = `${id}.Properties`;
  const S = (k: string) => (p[k] === undefined ? {} : { [k]: str(p[k], res, `${w}.${k}`) });
  const N = (k: string) => (p[k] === undefined ? {} : { [k]: num(p[k], `${w}.${k}`) });
  const B = (k: string) => (p[k] === undefined ? {} : { [k]: bool(p[k], `${w}.${k}`) });
  let input: Record<string, any>;
  switch (type) {
    case LT: {
      only(p, ['LaunchTemplateName', 'LaunchTemplateData', 'VersionDescription', 'TagSpecifications'], w);
      if (p.LaunchTemplateData === undefined) throw new MapperError(`${w}.LaunchTemplateData: missing`);
      input = {
        LaunchTemplateName: p.LaunchTemplateName === undefined ? TOKEN.name(id) : str(p.LaunchTemplateName, res, `${w}.LaunchTemplateName`),
        LaunchTemplateData: toShape(p.LaunchTemplateData, LT_DATA, res, `${w}.LaunchTemplateData`),
        ...S('VersionDescription'),
        ...(p.TagSpecifications === undefined ? {} : { TagSpecifications: toShape(p.TagSpecifications, [1, 0, 0, 0, LT_TAGSPEC], res, `${w}.TagSpecifications`) }),
      };
      break;
    }
    case VPC:
      only(p, ['CidrBlock', 'EnableDnsSupport', 'EnableDnsHostnames'], w);
      input = { ...S('CidrBlock'), ...B('EnableDnsSupport'), ...B('EnableDnsHostnames') };
      break;
    case SUBNET:
      only(p, ['VpcId', 'CidrBlock', 'AvailabilityZone', 'AvailabilityZoneId'], w);
      input = { ...S('VpcId'), ...S('CidrBlock'), ...S('AvailabilityZone'), ...S('AvailabilityZoneId') };
      break;
    case TOPIC:
      only(p, ['TopicName', 'FifoTopic'], w);
      input = { ...S('TopicName'), ...B('FifoTopic') };
      break;
    case QUEUE:
      only(p, ['QueueName', 'FifoQueue'], w);
      input = { ...S('QueueName'), ...B('FifoQueue') };
      break;
    case ROLE: {
      only(p, ['AssumeRolePolicyDocument', 'Policies', 'ManagedPolicyArns'], w);
      const pols = p.Policies === undefined ? [] : p.Policies;
      if (!Array.isArray(pols)) throw new MapperError(`${w}.Policies: not a list`);
      input = {
        AssumeRolePolicyDocument: doc(p.AssumeRolePolicyDocument, res, `${w}.AssumeRolePolicyDocument`),
        Policies: pols.map((x: any, i: number) => {
          if (!isObj(x)) throw new MapperError(`${w}.Policies[${i}]: not an object`);
          only(x, ['PolicyName', 'PolicyDocument'], `${w}.Policies[${i}]`);
          return { PolicyName: str(x.PolicyName, res, `${w}.Policies[${i}].PolicyName`), PolicyDocument: doc(x.PolicyDocument, res, `${w}.Policies[${i}].PolicyDocument`) };
        }),
        ManagedPolicyArns: p.ManagedPolicyArns === undefined ? [] : toShape(p.ManagedPolicyArns, 64 | 0, res, `${w}.ManagedPolicyArns`),
      };
      break;
    }
    case FN: {
      only(p, ['Runtime', 'Handler', 'Role', 'Code', 'Timeout'], w);
      if (!isObj(p.Code)) throw new MapperError(`${w}.Code: not an object`);
      only(p.Code, ['ZipFile'], `${w}.Code`);
      input = { ...S('Runtime'), ...S('Handler'), ...S('Role'), ...N('Timeout'), ZipFile: str(p.Code.ZipFile, res, `${w}.Code.ZipFile`) };
      break;
    }
    case PERM:
      only(p, ['FunctionName', 'Action', 'Principal', 'SourceArn', 'SourceAccount'], w);
      input = { ...S('FunctionName'), ...S('Action'), ...S('Principal'), ...S('SourceArn'), ...S('SourceAccount') };
      break;
    default: { // TG
      only(p, ['Port', 'Protocol', 'VpcId', 'TargetType', 'TargetGroupAttributes'], w);
      const attrs = p.TargetGroupAttributes ?? [];
      if (!Array.isArray(attrs)) throw new MapperError(`${w}.TargetGroupAttributes: not a list`);
      input = {
        ...N('Port'), ...S('Protocol'), ...S('VpcId'), ...S('TargetType'),
        Attributes: attrs.map((a: any, i: number) => {
          if (!isObj(a)) throw new MapperError(`${w}.TargetGroupAttributes[${i}]: not an object`);
          only(a, ['Key', 'Value'], `${w}.TargetGroupAttributes[${i}]`);
          return { Key: str(a.Key, res, `${w}.TargetGroupAttributes[${i}].Key`), Value: typeof a.Value === 'string' ? a.Value : String(a.Value) };
        }),
      };
    }
  }
  return { id, type, judged: false, input };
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
  const lc = Object.keys(res).filter((k) => res[k]?.Type === LC);
  if (lc.length) {
    throw new MapperError(`${lc.join(', ')}: AWS::AutoScaling::LaunchConfiguration is not mapped `
      + '(the emulator answers CreateLaunchConfiguration with UnsupportedOperation, as new AWS accounts do)');
  }
  const others = Object.keys(res).filter((k) => !TYPES.includes(res[k]?.Type));
  if (others.length) throw new MapperError(`resources not mapped: ${others.map((k) => `${k} (${res[k]?.Type})`).join(', ')}`);
  if (!Object.values(res).some((r: any) => JUDGED.includes(r.Type))) throw new MapperError('no AWS::AutoScaling resource in the template');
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
  asg: asg.AutoScalingClient; ec2: ec2.EC2Client; elb: elb.ElasticLoadBalancingV2Client; iam: IAMClient; lambda: LambdaClient;
  sns: SNSClient; sqs: SQSClient; ssm: SSMClient; sts: STSClient;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      asg: new asg.AutoScalingClient(clientConfig(conn)),
      ec2: new ec2.EC2Client(clientConfig(conn)),
      elb: new elb.ElasticLoadBalancingV2Client(clientConfig(conn)),
      iam: new IAMClient(clientConfig(conn)),
      lambda: new LambdaClient(clientConfig(conn)),
      sns: new SNSClient(clientConfig(conn)),
      sqs: new SQSClient(clientConfig(conn)),
      ssm: new SSMClient(clientConfig(conn)),
      sts: new STSClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

interface Shared { account: string; ssm: Map<string, string> }
const shared = new WeakMap<EmulatorConnection, Promise<Shared>>();
function setup(conn: EmulatorConnection): Promise<Shared> {
  let a = shared.get(conn);
  if (!a) {
    a = (async () => ({ account: (await clients(conn).sts.send(new GetCallerIdentityCommand({}))).Account!, ssm: new Map<string, string>() }))()
      .catch((e) => { shared.delete(conn); throw e; });
    shared.set(conn, a);
  }
  return a;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rand = () => randomBytes(5).toString('hex');

interface Made { stack: string; refs: Record<string, string>; atts: Record<string, string>; names: Record<string, string> }

export function substitute(v: unknown, conn: { region: string }, sh: Shared, made: Made): any {
  if (typeof v === 'string') {
    return v.replace(TOKEN_RE, (m: string, kind: string, arg: string) => {
      switch (kind) {
        case 'account': return sh.account;
        case 'region': return conn.region;
        case 'stack': return made.stack;
        case 'ssm': return sh.ssm.get(arg) ?? m;
        case 'name': return made.names[arg] ?? m;
        case 'ref': return made.refs[arg] ?? m;
        default: return made.atts[arg] ?? m;
      }
    });
  }
  if (Array.isArray(v)) return v.map((x) => substitute(x, conn, sh, made));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, substitute(x, conn, sh, made)]));
  return v;
}

/** エラー文中の呼び出しごとの値（ARN・ID・生成した名前）を論理 ID に戻す（資格判定と最小化が文面の一致で判断するため）。 */
export function maskIds(message: string, made: Made): string {
  const pairs: [string, string][] = [
    ...Object.entries(made.atts).map(([k, v]): [string, string] => [v, `<${k}>`]),
    ...Object.entries(made.refs).map(([k, v]): [string, string] => [v, `<${k}>`]),
    ...Object.entries(made.names).map(([k, v]): [string, string] => [v, `<name:${k}>`]),
    [made.stack, '<stack>'] as [string, string],
  ].filter(([v]) => typeof v === 'string' && v.length > 3).sort((a, b) => b[0].length - a[0].length);
  let m = message;
  for (const [v, label] of pairs) m = m.split(v).join(label);
  return m;
}

/** 日時の項目を Date にする（送る直前だけ。入力・JSONL には文字列のまま残す）。 */
function withDates(input: Record<string, any>): Record<string, any> {
  const o = { ...input };
  for (const k of ['StartTime', 'EndTime']) if (typeof o[k] === 'string') o[k] = new Date(o[k]);
  return o;
}

// ---- 往復の比較用の正規化（送る入力は変えない）

/** Describe に同じ形で戻らない項目（別の Describe で見るもの、作成時だけの指示）。 */
const NOT_IN_DESCRIBE: Record<string, string[]> = {
  [ASG]: ['LifecycleHookSpecificationList', 'Tags', 'SkipZonalShiftValidation', 'InstanceId', 'VPCZoneIdentifier', 'DefaultInstanceWarmup'],
  [POLICY]: [],
  [SCHED]: [],
  [HOOK]: [],
  [WP]: ['AutoScalingGroupName'],
};

export function view(type: string, input: Record<string, any>): Record<string, any> {
  const v = clone(input);
  for (const k of NOT_IN_DESCRIBE[type] ?? []) delete v[k];
  if (type === ASG && v.LaunchTemplate) delete v.LaunchTemplate.LaunchTemplateName;
  for (const k of ['StartTime', 'EndTime']) if (typeof v[k] === 'string') v[k] = canonicalJson(new Date(v[k]));
  return v;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let steps: Step[];
  try {
    steps = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
  let sh: Shared;
  try {
    sh = await setup(conn);
    for (const m of JSON.stringify(steps).matchAll(/<<ssm:([^>]+)>>/g)) {
      if (!sh.ssm.has(m[1])) sh.ssm.set(m[1], (await c.ssm.send(new GetParameterCommand({ Name: m[1] }))).Parameter!.Value!);
    }
  } catch (e) {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage: 'account', errorCode: se?.code ?? '', errorMessage: se?.message ?? String((e as any)?.message ?? e) };
  }
  const made: Made = { stack: `cdkpf-${rand()}`, refs: {}, atts: {}, names: {} };
  const inconclusive = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: maskIds(se?.message ?? String(e?.message ?? e), made) };
  };
  const rejected = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return inconclusive(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', stage, errorCode: se.code, errorMessage: maskIds(se.message, made) };
  };
  const groups: string[] = [];
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  const reads: (() => Promise<void>)[] = [];
  try {
    for (const s of steps) {
      made.names[s.id] = `cdkpf-${s.id.slice(0, 20)}-${rand()}`;
      const input = substitute(s.input, conn, sh, made);
      if (!s.judged) {
        try {
          await prereq(c, s, input, made, cleanup);
        } catch (e) {
          return inconclusive(`${s.id} prerequisite`, e);
        }
        continue;
      }
      if (s.type === ASG) {
        try {
          await c.asg.send(new asg.CreateAutoScalingGroupCommand(input as any));
        } catch (e) { return rejected(`${s.id} CreateAutoScalingGroup`, e); }
        const name = input.AutoScalingGroupName;
        groups.push(name);
        made.refs[s.id] = name;
        const notes = s.notifications && substitute(s.notifications, conn, sh, made);
        for (const n of notes ?? []) {
          try {
            await c.asg.send(new asg.PutNotificationConfigurationCommand({ AutoScalingGroupName: name, ...n } as any));
          } catch (e) { return rejected(`${s.id} PutNotificationConfiguration`, e); }
        }
        for (const m of s.metrics ?? []) {
          try {
            await c.asg.send(new asg.EnableMetricsCollectionCommand({ AutoScalingGroupName: name, ...substitute(m, conn, sh, made) } as any));
          } catch (e) { return rejected(`${s.id} EnableMetricsCollection`, e); }
        }
        reads.push(async () => {
          const g = (await c.asg.send(new asg.DescribeAutoScalingGroupsCommand({ AutoScalingGroupNames: [name] }))).AutoScalingGroups?.[0];
          if (!g) { mismatches.push(`${s.id}: missing in DescribeAutoScalingGroups`); return; }
          mismatches.push(...subsetMismatches(canonicalJson(view(ASG, input)), canonicalJson(g), `${s.id}.`));
          if (input.VPCZoneIdentifier !== undefined) {
            const a = String(input.VPCZoneIdentifier).split(',').sort().join(',');
            const b = String(g.VPCZoneIdentifier ?? '').split(',').sort().join(',');
            if (a !== b) mismatches.push(`${s.id}.VPCZoneIdentifier: submitted ${a} != returned ${b}`);
          }
          for (const t of input.Tags ?? []) {
            const got = (g.Tags ?? []).find((x) => x.Key === t.Key);
            if (!got || got.Value !== (t.Value ?? '') || (t.PropagateAtLaunch !== undefined && got.PropagateAtLaunch !== t.PropagateAtLaunch)) {
              mismatches.push(`${s.id}.Tags: ${t.Key} not returned as sent`);
            }
          }
          if (input.LifecycleHookSpecificationList?.length) {
            const hooks = (await c.asg.send(new asg.DescribeLifecycleHooksCommand({ AutoScalingGroupName: name }))).LifecycleHooks ?? [];
            for (const h of input.LifecycleHookSpecificationList) {
              const got = hooks.find((x) => x.LifecycleHookName === h.LifecycleHookName);
              if (!got) mismatches.push(`${s.id}.LifecycleHookSpecificationList: ${h.LifecycleHookName} missing in DescribeLifecycleHooks`);
              else mismatches.push(...subsetMismatches(canonicalJson(h), canonicalJson(got), `${s.id}.LifecycleHookSpecificationList.`));
            }
          }
          if (notes?.length) {
            const got = (await c.asg.send(new asg.DescribeNotificationConfigurationsCommand({ AutoScalingGroupNames: [name] }))).NotificationConfigurations ?? [];
            for (const n of notes) {
              for (const t of n.NotificationTypes ?? []) {
                if (!got.some((x) => x.TopicARN === n.TopicARN && x.NotificationType === t)) mismatches.push(`${s.id}.NotificationConfigurations: ${t} missing`);
              }
            }
          }
          if (s.metrics?.length && !(g.EnabledMetrics ?? []).length) mismatches.push(`${s.id}.MetricsCollection: no EnabledMetrics returned`);
        });
        continue;
      }
      const groupName = String(input.AutoScalingGroupName ?? '');
      if (s.type === POLICY) {
        let arn: string;
        try {
          arn = (await c.asg.send(new asg.PutScalingPolicyCommand(input as any))).PolicyARN!;
        } catch (e) { return rejected(`${s.id} PutScalingPolicy`, e); }
        made.refs[s.id] = arn;
        made.atts[`${s.id}.Arn`] = arn;
        reads.push(async () => {
          const got = (await c.asg.send(new asg.DescribePoliciesCommand({ AutoScalingGroupName: groupName, PolicyNames: [input.PolicyName] }))).ScalingPolicies?.[0];
          if (!got) mismatches.push(`${s.id}: missing in DescribePolicies`);
          else mismatches.push(...subsetMismatches(canonicalJson(view(POLICY, input)), canonicalJson(got), `${s.id}.`));
        });
      } else if (s.type === SCHED) {
        try {
          await c.asg.send(new asg.PutScheduledUpdateGroupActionCommand(withDates(input) as any));
        } catch (e) { return rejected(`${s.id} PutScheduledUpdateGroupAction`, e); }
        reads.push(async () => {
          const got = (await c.asg.send(new asg.DescribeScheduledActionsCommand({
            AutoScalingGroupName: groupName, ScheduledActionNames: [input.ScheduledActionName],
          }))).ScheduledUpdateGroupActions?.[0];
          if (!got) mismatches.push(`${s.id}: missing in DescribeScheduledActions`);
          else mismatches.push(...subsetMismatches(canonicalJson(view(SCHED, input)), canonicalJson(got), `${s.id}.`));
        });
      } else if (s.type === HOOK) {
        try {
          await c.asg.send(new asg.PutLifecycleHookCommand(input as any));
        } catch (e) { return rejected(`${s.id} PutLifecycleHook`, e); }
        reads.push(async () => {
          const got = (await c.asg.send(new asg.DescribeLifecycleHooksCommand({
            AutoScalingGroupName: groupName, LifecycleHookNames: [input.LifecycleHookName],
          }))).LifecycleHooks?.[0];
          if (!got) mismatches.push(`${s.id}: missing in DescribeLifecycleHooks`);
          else mismatches.push(...subsetMismatches(canonicalJson(view(HOOK, input)), canonicalJson(got), `${s.id}.`));
        });
      } else {
        try {
          await c.asg.send(new asg.PutWarmPoolCommand(input as any));
        } catch (e) { return rejected(`${s.id} PutWarmPool`, e); }
        reads.push(async () => {
          const got = (await c.asg.send(new asg.DescribeWarmPoolCommand({ AutoScalingGroupName: groupName }))).WarmPoolConfiguration;
          if (!got) mismatches.push(`${s.id}: missing in DescribeWarmPool`);
          else mismatches.push(...subsetMismatches(canonicalJson(view(WP, input)), canonicalJson(got), `${s.id}.`));
        });
      }
    }
    try {
      for (const r of reads) await r();
    } catch (e) {
      return inconclusive('describe', e);
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches.map((m) => maskIds(m, made)) };
  } finally {
    for (const g of groups.reverse()) {
      await c.asg.send(new asg.DeleteAutoScalingGroupCommand({ AutoScalingGroupName: g, ForceDelete: true })).catch(() => undefined);
    }
    for (const f of cleanup.reverse()) {
      for (let i = 0; i < 10; i++) {
        try { await f(); break; } catch (e) {
          // 依存がまだ消えていない（サブネットに残った ENI など）ときは少し待って繰り返す
          if (!/DependencyViolation|InUse|in use/i.test(String((e as any)?.name ?? '') + String((e as any)?.message ?? ''))) break;
          await sleep(300);
        }
      }
    }
  }
}

async function prereq(c: Clients, s: Step, input: Record<string, any>, made: Made, cleanup: (() => Promise<unknown>)[]): Promise<void> {
  const name = made.names[s.id];
  switch (s.type) {
    case LT: {
      const lt = (await c.ec2.send(new ec2.CreateLaunchTemplateCommand(input as any))).LaunchTemplate!;
      cleanup.push(() => c.ec2.send(new ec2.DeleteLaunchTemplateCommand({ LaunchTemplateId: lt.LaunchTemplateId })));
      made.refs[s.id] = lt.LaunchTemplateId!;
      Object.assign(made.atts, {
        [`${s.id}.LaunchTemplateId`]: lt.LaunchTemplateId!,
        [`${s.id}.LatestVersionNumber`]: String(lt.LatestVersionNumber),
        [`${s.id}.DefaultVersionNumber`]: String(lt.DefaultVersionNumber),
      });
      return;
    }
    case VPC: {
      const id = (await c.ec2.send(new ec2.CreateVpcCommand({ CidrBlock: input.CidrBlock }))).Vpc!.VpcId!;
      cleanup.push(() => c.ec2.send(new ec2.DeleteVpcCommand({ VpcId: id })));
      for (const k of ['EnableDnsSupport', 'EnableDnsHostnames']) {
        if (input[k] !== undefined) await c.ec2.send(new ec2.ModifyVpcAttributeCommand({ VpcId: id, [k]: { Value: input[k] } }));
      }
      made.refs[s.id] = id;
      Object.assign(made.atts, { [`${s.id}.VpcId`]: id, [`${s.id}.CidrBlock`]: input.CidrBlock });
      return;
    }
    case SUBNET: {
      const sn = (await c.ec2.send(new ec2.CreateSubnetCommand(input as any))).Subnet!;
      cleanup.push(() => c.ec2.send(new ec2.DeleteSubnetCommand({ SubnetId: sn.SubnetId })));
      made.refs[s.id] = sn.SubnetId!;
      Object.assign(made.atts, { [`${s.id}.SubnetId`]: sn.SubnetId!, [`${s.id}.AvailabilityZone`]: sn.AvailabilityZone! });
      return;
    }
    case TOPIC: {
      const fifo = input.FifoTopic === true;
      const tname = `${input.TopicName ? String(input.TopicName).replace(/\.fifo$/, '') : name}-${rand()}${fifo ? '.fifo' : ''}`;
      const arn = (await c.sns.send(new CreateTopicCommand({ Name: tname, ...(fifo ? { Attributes: { FifoTopic: 'true' } } : {}) }))).TopicArn!;
      cleanup.push(() => c.sns.send(new DeleteTopicCommand({ TopicArn: arn })));
      made.refs[s.id] = arn;
      Object.assign(made.atts, { [`${s.id}.TopicArn`]: arn, [`${s.id}.TopicName`]: tname });
      return;
    }
    case QUEUE: {
      // 書かれた名前はそのまま（Fn::Sub の ${AWS::StackName} が呼び出しごとに変わる）。無ければ生成する
      const fifo = input.FifoQueue === true;
      const qname = input.QueueName ?? `${name}${fifo ? '.fifo' : ''}`;
      const url = (await c.sqs.send(new CreateQueueCommand({ QueueName: qname, ...(fifo ? { Attributes: { FifoQueue: 'true' } } : {}) }))).QueueUrl!;
      cleanup.push(() => c.sqs.send(new DeleteQueueCommand({ QueueUrl: url })));
      const arn = (await c.sqs.send(new GetQueueAttributesCommand({ QueueUrl: url, AttributeNames: ['QueueArn'] }))).Attributes!.QueueArn!;
      made.refs[s.id] = url;
      Object.assign(made.atts, { [`${s.id}.Arn`]: arn, [`${s.id}.QueueName`]: qname, [`${s.id}.QueueUrl`]: url });
      return;
    }
    case ROLE: {
      const role = (await c.iam.send(new CreateRoleCommand({ RoleName: name, AssumeRolePolicyDocument: JSON.stringify(input.AssumeRolePolicyDocument) }))).Role!;
      const pols: string[] = [];
      const managed: string[] = [];
      cleanup.push(async () => {
        for (const p of pols) await c.iam.send(new DeleteRolePolicyCommand({ RoleName: name, PolicyName: p })).catch(() => undefined);
        for (const m of managed) await c.iam.send(new DetachRolePolicyCommand({ RoleName: name, PolicyArn: m })).catch(() => undefined);
        return c.iam.send(new DeleteRoleCommand({ RoleName: name }));
      });
      for (const p of input.Policies) {
        await c.iam.send(new PutRolePolicyCommand({ RoleName: name, PolicyName: p.PolicyName, PolicyDocument: JSON.stringify(p.PolicyDocument) }));
        pols.push(p.PolicyName);
      }
      for (const m of input.ManagedPolicyArns) {
        await c.iam.send(new AttachRolePolicyCommand({ RoleName: name, PolicyArn: m }));
        managed.push(m);
      }
      made.refs[s.id] = name;
      Object.assign(made.atts, { [`${s.id}.Arn`]: role.Arn!, [`${s.id}.RoleId`]: role.RoleId! });
      return;
    }
    case FN: {
      const file = String(input.Runtime ?? '').startsWith('node') ? 'index.js' : 'index.py';
      const f = await c.lambda.send(new CreateFunctionCommand({
        FunctionName: name, Runtime: input.Runtime, Handler: input.Handler, Role: input.Role, Timeout: input.Timeout,
        Code: { ZipFile: zipOne(file, input.ZipFile) },
      }));
      cleanup.push(() => c.lambda.send(new DeleteFunctionCommand({ FunctionName: name })));
      for (let i = 0; i < 40; i++) {
        const cfg = await c.lambda.send(new GetFunctionConfigurationCommand({ FunctionName: name }));
        if (cfg.State === 'Active') break;
        if (cfg.State === 'Failed') throw new Error(`function ${s.id} Failed: ${cfg.StateReason}`);
        await sleep(250);
      }
      made.refs[s.id] = name;
      made.atts[`${s.id}.Arn`] = f.FunctionArn!;
      return;
    }
    case PERM:
      await c.lambda.send(new AddPermissionCommand({ ...input, StatementId: `cdkpf-${rand()}` } as any));
      return;
    default: { // TG
      const { Attributes, ...rest } = input;
      const tg = (await c.elb.send(new elb.CreateTargetGroupCommand({ Name: `cdkpf-${rand()}`, ...rest } as any))).TargetGroups![0];
      cleanup.push(() => c.elb.send(new elb.DeleteTargetGroupCommand({ TargetGroupArn: tg.TargetGroupArn })));
      if (Attributes.length) await c.elb.send(new elb.ModifyTargetGroupAttributesCommand({ TargetGroupArn: tg.TargetGroupArn, Attributes }));
      made.refs[s.id] = tg.TargetGroupArn!;
      Object.assign(made.atts, { [`${s.id}.TargetGroupArn`]: tg.TargetGroupArn!, [`${s.id}.TargetGroupName`]: tg.TargetGroupName! });
    }
  }
}

// ---------------------------------------------------------------- template helpers

const idsOf = (template: any, type: string): string[] => Object.keys(template?.Resources ?? {}).filter((k) => template.Resources[k]?.Type === type).sort();

export function withProps(template: any, id: string, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
const a = (n: number) => 'a'.repeat(n);
const tags = (n: number, f: (i: number) => Record<string, unknown> = (i) => ({ Key: `k${i}`, Value: 'v', PropagateAtLaunch: true })) => Array.from({ length: n }, (_, i) => f(i));
const LAUNCHING = 'autoscaling:EC2_INSTANCE_LAUNCHING';
const TERMINATING = 'autoscaling:EC2_INSTANCE_TERMINATING';
const spec = (name: string, extra: Record<string, unknown> = {}) => ({ LifecycleHookName: name, LifecycleTransition: LAUNCHING, ...extra });
const step = (lo: number | undefined, up: number | undefined, adj: number) => ({
  ...(lo === undefined ? {} : { MetricIntervalLowerBound: lo }), ...(up === undefined ? {} : { MetricIntervalUpperBound: up }), ScalingAdjustment: adj,
});
const mq = (id: string, extra: Record<string, unknown> = {}) => ({
  Id: id, MetricStat: { Metric: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2' }, Stat: 'Average' }, ReturnData: true, ...extra,
});
const ALB_LABEL = 'app/my-alb/778d41231b141a0f/targetgroup/my-alb-target-group/943f017f100becff';

/** プロパティごとの値域の代表（境界の両側、enum の外、大文字小文字、空）。 */
export const VALUES: Record<string, Record<string, unknown[]>> = {
  [ASG]: {
    MinSize: ['0', '1', '-1', '2'],
    MaxSize: ['0', '1', '-1', '10'],
    DesiredCapacity: ['0', '1', '-1', '2', '11'],
    Cooldown: ['0', '-1', '300'],
    HealthCheckType: ['EC2', 'ELB', 'VPC_LATTICE', 'EBS', 'EC2,ELB', 'ELB,EBS', 'ec2', 'Foo', ''],
    HealthCheckGracePeriod: [0, -1, 300, 86400],
    MaxInstanceLifetime: [0, 1, 86399, 86400, 31536000, 31536001, -1],
    DefaultInstanceWarmup: [-1, 0, 3600],
    TerminationPolicies: [['Default'], ['OldestInstance', 'NewestInstance'], ['OldestLaunchTemplate'], ['Foo'], [],
      ['arn:aws:lambda:us-east-1:123456789012:function:f'], [{ 'Fn::Sub': 'arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:missing' }]],
    AvailabilityZones: [['us-east-1a'], ['us-east-1a', 'us-east-1b'], ['us-east-1a', 'us-east-1a'], ['us-east-1z'], ['us-west-2a'], []],
    AvailabilityZoneIds: [['use1-az1'], ['use1-az1', 'use1-az2'], ['use1-az9'], ['usw2-az1'], []],
    MetricsCollection: [[{ Granularity: '1Minute' }], [{ Granularity: '5Minute' }], [{ Granularity: '1Minute', Metrics: ['GroupMinSize'] }],
      [{ Granularity: '1Minute', Metrics: ['Foo'] }], [{ Granularity: '1Minute', Metrics: ['WarmPoolMinSize', 'GroupAndWarmPoolTotalCapacity'] }],
      [{ Metrics: ['GroupMinSize'] }], [{ Granularity: '1Minute' }, { Granularity: '1Minute', Metrics: ['GroupMaxSize'] }]],
    Tags: [[], tags(1), tags(50), tags(51), tags(1, () => ({ Key: 'aws:foo', Value: 'v', PropagateAtLaunch: true })),
      tags(1, () => ({ Key: 'AWS:foo', Value: 'v', PropagateAtLaunch: true })), tags(1, () => ({ Key: '', Value: 'v', PropagateAtLaunch: true })),
      tags(1, () => ({ Key: a(128), Value: a(256), PropagateAtLaunch: false })), tags(1, () => ({ Key: a(129), Value: 'v', PropagateAtLaunch: true })),
      tags(1, () => ({ Key: 'k', Value: a(257), PropagateAtLaunch: true })), tags(2, () => ({ Key: 'k', Value: 'v', PropagateAtLaunch: true }))],
    InstanceMaintenancePolicy: [{ MinHealthyPercentage: 90, MaxHealthyPercentage: 120 }, { MinHealthyPercentage: -1, MaxHealthyPercentage: -1 },
      { MinHealthyPercentage: 100, MaxHealthyPercentage: 100 }, { MinHealthyPercentage: 0, MaxHealthyPercentage: 100 },
      { MinHealthyPercentage: 100, MaxHealthyPercentage: 200 }, { MinHealthyPercentage: 100, MaxHealthyPercentage: 201 },
      { MinHealthyPercentage: 50, MaxHealthyPercentage: 150 }, { MinHealthyPercentage: 50, MaxHealthyPercentage: 151 },
      { MinHealthyPercentage: 90 }, { MaxHealthyPercentage: 120 }, {}],
    CapacityReservationSpecification: [{ CapacityReservationPreference: 'default' }, { CapacityReservationPreference: 'none' },
      { CapacityReservationPreference: 'capacity-reservations-only' }, { CapacityReservationPreference: 'capacity-reservations-first' },
      { CapacityReservationPreference: 'none', CapacityReservationTarget: { CapacityReservationIds: ['cr-0123456789abcdef0'] } },
      { CapacityReservationPreference: 'default', CapacityReservationTarget: { CapacityReservationIds: ['cr-0123456789abcdef0'] } },
      { CapacityReservationPreference: 'Foo' }, {}],
    AvailabilityZoneDistribution: [{ CapacityDistributionStrategy: 'balanced-only' }, { CapacityDistributionStrategy: 'balanced-best-effort' },
      { CapacityDistributionStrategy: 'Foo' }],
    AvailabilityZoneImpairmentPolicy: [{ ZonalShiftEnabled: true, ImpairedZoneHealthCheckBehavior: 'ReplaceUnhealthy' },
      { ZonalShiftEnabled: false, ImpairedZoneHealthCheckBehavior: 'IgnoreUnhealthy' }, { ZonalShiftEnabled: true, ImpairedZoneHealthCheckBehavior: 'Foo' },
      { ZonalShiftEnabled: true }],
    DesiredCapacityType: ['units', 'vcpu', 'memory-mib', 'Foo'],
    CapacityRebalance: [true, false],
    NewInstancesProtectedFromScaleIn: [true],
    SkipZonalShiftValidation: [true],
    InstanceLifecyclePolicy: [{ RetentionTriggers: { TerminateHookAbandon: 'retain' } }, { RetentionTriggers: { TerminateHookAbandon: 'terminate' } },
      { RetentionTriggers: { TerminateHookAbandon: 'Foo' } }],
    LifecycleHookSpecificationList: [[spec('h1')], [spec('h1'), spec('h1')], tags(5, (i) => spec(`h${i}`)), tags(6, (i) => spec(`h${i}`)),
      [spec('h1', { LifecycleTransition: 'autoscaling:EC2_INSTANCE_LAUNCH' })], [spec('h1', { LifecycleTransition: TERMINATING })],
      [spec('h1', { HeartbeatTimeout: 29 })], [spec('h1', { HeartbeatTimeout: 30 })], [spec('h1', { HeartbeatTimeout: 7200 })], [spec('h1', { HeartbeatTimeout: 7201 })],
      [spec('h1', { DefaultResult: 'ABANDON' })], [spec('h1', { DefaultResult: 'Foo' })], [spec('h1', { NotificationMetadata: a(1024) })],
      [spec('h1', { NotificationMetadata: a(1025) })], [{ LifecycleTransition: LAUNCHING }], [spec(a(255))], [spec(a(256))], [spec('h 1')]],
  },
  [POLICY]: {
    PolicyType: ['SimpleScaling', 'StepScaling', 'TargetTrackingScaling', 'PredictiveScaling', 'Foo', ''],
    AdjustmentType: ['ChangeInCapacity', 'ExactCapacity', 'PercentChangeInCapacity', 'Foo'],
    ScalingAdjustment: [-1, 0, 1, 100],
    MinAdjustmentMagnitude: [-1, 0, 1],
    Cooldown: ['0', '-1', '300'],
    EstimatedInstanceWarmup: [-1, 0, 300],
    MetricAggregationType: ['Average', 'Minimum', 'Maximum', 'Sum', 'Foo'],
    StepAdjustments: [[], [step(0, undefined, 1)], [step(undefined, 0, -1)], [step(0, 10, 1), step(10, undefined, 2)],
      [step(0, 10, 1), step(20, undefined, 2)], [step(0, 10, 1), step(5, undefined, 2)], [step(10, 5, 1)], [step(undefined, undefined, 1)],
      [step(undefined, 0, -1), step(undefined, 10, 1)], [step(0, undefined, 1), step(10, undefined, 2)], [step(-10, 0, 1)], [step(0, 10, 1)],
      [step(undefined, -10, 1)], [step(0, 0, 1)], tags(20, (i) => step(i * 10, i === 19 ? undefined : i * 10 + 10, 1)),
      tags(21, (i) => step(i * 10, i === 20 ? undefined : i * 10 + 10, 1)), [step(0, undefined, -1)]],
    TargetTrackingConfiguration: [
      { PredefinedMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' }, TargetValue: 50 },
      { PredefinedMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' }, TargetValue: 0 },
      { PredefinedMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' }, TargetValue: -1 },
      { PredefinedMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' }, TargetValue: 50, DisableScaleIn: true },
      { PredefinedMetricSpecification: { PredefinedMetricType: 'ALBRequestCountPerTarget' }, TargetValue: 50 },
      { PredefinedMetricSpecification: { PredefinedMetricType: 'ALBRequestCountPerTarget', ResourceLabel: ALB_LABEL }, TargetValue: 50 },
      { PredefinedMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization', ResourceLabel: ALB_LABEL }, TargetValue: 50 },
      { PredefinedMetricSpecification: { PredefinedMetricType: 'Foo' }, TargetValue: 50 },
      { TargetValue: 50 },
      { CustomizedMetricSpecification: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2', Statistic: 'Average' }, TargetValue: 50 },
      { CustomizedMetricSpecification: { MetricName: 'CPUUtilization', Statistic: 'Average' }, TargetValue: 50 },
      { CustomizedMetricSpecification: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2' }, TargetValue: 50 },
      { CustomizedMetricSpecification: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2', Statistic: 'Foo' }, TargetValue: 50 },
      { CustomizedMetricSpecification: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2', Statistic: 'Average', Period: 60 }, TargetValue: 50 },
      { CustomizedMetricSpecification: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2', Statistic: 'Average', Period: 10 }, TargetValue: 50 },
      { CustomizedMetricSpecification: { Metrics: [mq('m1')] }, TargetValue: 50 },
      { CustomizedMetricSpecification: { Metrics: [mq('m1', { ReturnData: false })] }, TargetValue: 50 },
      { CustomizedMetricSpecification: { Metrics: [mq('m1'), mq('m2')] }, TargetValue: 50 },
      { CustomizedMetricSpecification: { Metrics: [mq('m1', { ReturnData: false }), { Id: 'e1', Expression: 'm1 * 2', ReturnData: true }] }, TargetValue: 50 },
      { CustomizedMetricSpecification: { Metrics: [{ ...mq('m1'), Expression: 'm1' }] }, TargetValue: 50 },
      { CustomizedMetricSpecification: { Metrics: [{ Id: 'm1', ReturnData: true }] }, TargetValue: 50 },
      { CustomizedMetricSpecification: { Metrics: [mq('m1', { MetricStat: { Metric: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2' }, Stat: 'Average', Period: 60 } })] }, TargetValue: 50 },
      { CustomizedMetricSpecification: { Metrics: [mq('m1', { MetricStat: { Metric: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2' }, Stat: 'Average', Period: 61 } })] }, TargetValue: 50 },
      { CustomizedMetricSpecification: { Metrics: [mq('m1', { MetricStat: { Metric: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2' }, Stat: 'Average', Period: 10 } }), mq('m2', { ReturnData: false })] }, TargetValue: 50 },
      { CustomizedMetricSpecification: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2', Statistic: 'Average', Metrics: [mq('m1')] }, TargetValue: 50 },
      { CustomizedMetricSpecification: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2', Statistic: 'Average' },
        PredefinedMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' }, TargetValue: 50 },
    ],
    PredictiveScalingConfiguration: [
      { MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { MetricSpecifications: [{ TargetValue: 0, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ALBRequestCount' } }] },
      { MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ALBRequestCount', ResourceLabel: ALB_LABEL } }] },
      { MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'Foo' } }] },
      { MetricSpecifications: [] },
      { MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } },
        { TargetValue: 60, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGNetworkIn' } }] },
      { MetricSpecifications: [{ TargetValue: 50 }] },
      { MetricSpecifications: [{ TargetValue: 50, PredefinedLoadMetricSpecification: { PredefinedMetricType: 'ASGTotalCPUUtilization' } }] },
      { MetricSpecifications: [{ TargetValue: 50, PredefinedScalingMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' } }] },
      { MetricSpecifications: [{ TargetValue: 50, PredefinedLoadMetricSpecification: { PredefinedMetricType: 'ASGTotalCPUUtilization' },
        PredefinedScalingMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' } }] },
      { MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' },
        PredefinedLoadMetricSpecification: { PredefinedMetricType: 'ASGTotalCPUUtilization' } }] },
      { MetricSpecifications: [{ TargetValue: 50, CustomizedLoadMetricSpecification: { MetricDataQueries: [mq('l1', { MetricStat: { Metric: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2' }, Stat: 'Sum' } })] },
        PredefinedScalingMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' } }] },
      { MetricSpecifications: [{ TargetValue: 50, CustomizedLoadMetricSpecification: { MetricDataQueries: [mq('l1', { ReturnData: false })] },
        PredefinedScalingMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' } }] },
      { MetricSpecifications: [{ TargetValue: 50, CustomizedLoadMetricSpecification: { MetricDataQueries: [mq('l1'), mq('l1')] },
        PredefinedScalingMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' } }] },
      { MetricSpecifications: [{ TargetValue: 50, CustomizedCapacityMetricSpecification: { MetricDataQueries: [mq('c1')] },
        PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { Mode: 'ForecastAndScale', MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { Mode: 'Foo', MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { MaxCapacityBreachBehavior: 'IncreaseMaxCapacity', MaxCapacityBuffer: 10,
        MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { MaxCapacityBreachBehavior: 'IncreaseMaxCapacity', MaxCapacityBuffer: 101,
        MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { MaxCapacityBreachBehavior: 'IncreaseMaxCapacity',
        MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { MaxCapacityBreachBehavior: 'HonorMaxCapacity', MaxCapacityBuffer: 10,
        MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { MaxCapacityBuffer: 10, MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { SchedulingBufferTime: 3600, MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
      { SchedulingBufferTime: 3601, MetricSpecifications: [{ TargetValue: 50, PredefinedMetricPairSpecification: { PredefinedMetricType: 'ASGCPUUtilization' } }] },
    ],
  },
  [SCHED]: {
    MinSize: ['-1', '0', '1', '5'],
    MaxSize: ['-1', '0', '1', '10'],
    DesiredCapacity: ['-1', '0', '1', '5', '11'],
    Recurrence: ['0 9 * * *', '0 9 * * MON-FRI', '*/5 * * * *', 'cron(0 9 * * ? *)', '0 9 * * ?', '0 9 ? * *', '60 9 * * *', '0 24 * * *',
      '0 9 32 * *', '0 9 0 * *', '0 9 * 13 *', '0 9 * * 8', '0 9 * * 7', '0 9 * * * *', '0 9 * *', '@daily', '', 'rate(5 minutes)', '0 9 L * *'],
    StartTime: ['2099-01-01T00:00:00Z', '2020-01-01T00:00:00Z', '2099-01-01T00:00:00.000Z', '2099-06-01T09:00:00+09:00'],
    EndTime: ['2099-12-31T00:00:00Z', '2020-01-01T00:00:00Z', '2098-12-31T00:00:00Z', '2099-01-01T00:00:00Z'],
    TimeZone: ['UTC', 'Etc/UTC', 'America/New_York', 'Asia/Tokyo', 'EST', 'JST', 'GMT', 'Foo/Bar', 'UTC+9', 'utc', ''],
  },
  [HOOK]: {
    LifecycleTransition: [LAUNCHING, TERMINATING, 'autoscaling:EC2_INSTANCE_LAUNCH', 'EC2_INSTANCE_LAUNCHING', 'autoscaling:ec2_instance_launching', ''],
    DefaultResult: ['CONTINUE', 'ABANDON', 'continue', 'DEFAULT', 'Foo', ''],
    HeartbeatTimeout: [29, 30, 7200, 7201, -1, '60'],
    LifecycleHookName: ['h', a(255), a(256), 'h 1', 'h/1', ''],
    NotificationMetadata: ['x', a(1023), a(1024), a(1025), ''],
    NotificationTargetARN: ['arn:aws:sns:us-east-1:123456789012:missing', { 'Fn::Sub': 'arn:aws:sns:us-west-2:${AWS::AccountId}:x' }, 'cdkpf-notify-topic',
      { 'Fn::Sub': 'arn:aws:sqs:${AWS::Region}:${AWS::AccountId}:missing' }, { 'Fn::Sub': 'arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:missing' }],
  },
  [WP]: {
    MinSize: [-1, 0, 1, 2],
    MaxGroupPreparedCapacity: [-2, -1, 0, 1, 10],
    PoolState: ['Stopped', 'Running', 'Hibernated', 'Foo', 'stopped', ''],
    InstanceReusePolicy: [{ ReuseOnScaleIn: true }, { ReuseOnScaleIn: false }, {}],
  },
};

/** MixedInstancesPolicy の中の値。 */
/** 本物のインスタンスタイプ 50 個（Overrides の 40 個の上限の両側を作る）。 */
const OVERRIDE_TYPES = ['t3', 't3a', 'm5', 'm5a', 'c5', 'r5', 'm6i', 'c6i', 'r6i', 'm6a'].flatMap((f) => ['large', 'xlarge', '2xlarge', '4xlarge', '8xlarge'].map((s) => `${f}.${s}`));
const IR = (extra: Record<string, unknown> = {}) => ({ VCpuCount: { Min: 1, Max: 4 }, MemoryMiB: { Min: 1024 }, ...extra });
const MIXED: Record<string, unknown[]> = {
  'InstancesDistribution.OnDemandAllocationStrategy': ['prioritized', 'lowest-price', 'Foo'],
  'InstancesDistribution.OnDemandBaseCapacity': [-1, 0, 1],
  'InstancesDistribution.OnDemandPercentageAboveBaseCapacity': [-1, 0, 100, 101],
  'InstancesDistribution.SpotAllocationStrategy': ['lowest-price', 'capacity-optimized', 'capacity-optimized-prioritized', 'price-capacity-optimized', 'Foo'],
  'InstancesDistribution.SpotInstancePools': [0, 1, 20, 21],
  'InstancesDistribution.SpotMaxPrice': ['', '0.05', 'abc'],
  'LaunchTemplate.Overrides': [
    [], [{ InstanceType: 't3.micro' }], [{ InstanceType: 't3.micro' }, { InstanceType: 't3.small' }],
    [{ InstanceType: 't3.micro' }, { InstanceType: 't3.micro' }], [{ InstanceType: 'x9.huge' }],
    tags(40, (i) => ({ InstanceType: OVERRIDE_TYPES[i] })), tags(41, (i) => ({ InstanceType: OVERRIDE_TYPES[i] })),
    [{ InstanceType: 't3.micro', WeightedCapacity: '1' }, { InstanceType: 't3.small', WeightedCapacity: '2' }],
    [{ InstanceType: 't3.micro', WeightedCapacity: '1' }, { InstanceType: 't3.small' }],
    [{ InstanceType: 't3.micro', WeightedCapacity: '0' }], [{ InstanceType: 't3.micro', WeightedCapacity: '1000' }], [{ InstanceType: 't3.micro', WeightedCapacity: '1000.5' }],
    [{ InstanceRequirements: IR() }], [{ InstanceRequirements: IR() }, { InstanceRequirements: IR() }, { InstanceRequirements: IR() }, { InstanceRequirements: IR() }],
    tags(5, () => ({ InstanceRequirements: IR() })), [{ InstanceRequirements: IR() }, { InstanceType: 't3.micro' }],
    [{ InstanceType: 't3.micro', InstanceRequirements: IR() }],
    [{ InstanceRequirements: IR({ VCpuCount: { Min: 4, Max: 1 } }) }], [{ InstanceRequirements: IR({ VCpuCount: { Min: 0 } }) }],
    [{ InstanceRequirements: IR({ AllowedInstanceTypes: ['t3.*'], ExcludedInstanceTypes: ['t3.nano'] }) }],
    [{ InstanceRequirements: IR({ AllowedInstanceTypes: ['t3.*'] }) }],
    [{ InstanceRequirements: IR({ SpotMaxPricePercentageOverLowestPrice: 50, MaxSpotPriceAsPercentageOfOptimalOnDemandPrice: 50 }) }],
    [{ InstanceRequirements: IR({ MaxSpotPriceAsPercentageOfOptimalOnDemandPrice: 50 }) }],
    [{ InstanceRequirements: IR({ OnDemandMaxPricePercentageOverLowestPrice: 0 }) }],
  ],
};

/** 外すと参照が崩れるだけのプロパティ（外す変異を作らない）。 */
const KEEP = new Set(['AutoScalingGroupName']);

function getPath(o: any, p: string): any {
  return p.split('.').reduce((x, k) => (isObj(x) ? x[k] : undefined), o);
}
function setPath(o: any, p: string, v: unknown): void {
  const ks = p.split('.');
  let x = o;
  for (const k of ks.slice(0, -1)) { if (!isObj(x[k])) x[k] = {}; x = x[k]; }
  x[ks[ks.length - 1]] = clone(v);
}

const intrinsic = (v: Record<string, any>) => Object.keys(v).length === 1 && (Object.keys(v)[0] === 'Ref' || Object.keys(v)[0].startsWith('Fn::'));

function* gResource(template: any, id: string, full: boolean): Iterable<Mutant> {
  const r = template.Resources[id];
  const props: Props = r.Properties ?? {};
  const kind = (k: string) => `${r.Type.slice(AS.length)}.${k}`;
  for (const k of Object.keys(props)) {
    if (KEEP.has(k)) continue;
    const c = clone(props); delete c[k]; yield [`omission-${kind(k)}`, withProps(template, id, c)];
  }
  if (!full) {
    for (const k of ['PolicyType', 'MinSize', 'MaxSize']) for (const v of VALUES[r.Type]?.[k] ?? []) yield [`value-${kind(k)}`, withProps(template, id, { ...props, [k]: clone(v) })];
    return;
  }
  for (const [k, vals] of Object.entries(VALUES[r.Type] ?? {})) {
    if (r.Type === ASG && k === 'AvailabilityZoneIds' && props.AvailabilityZones !== undefined) {
      // AvailabilityZones の代わりに
      for (const v of vals) { const c = clone(props); delete c.AvailabilityZones; c[k] = clone(v); yield [`value-${kind(k)}`, withProps(template, id, c)]; }
      continue;
    }
    for (const v of vals) yield [`value-${kind(k)}`, withProps(template, id, { ...props, [k]: clone(v) })];
  }
  // 入れ子の省略と、配列の要素ごとの省略
  for (const [k, v] of Object.entries(props)) {
    if (KEEP.has(k)) continue;
    if (isObj(v) && !intrinsic(v)) for (const f of Object.keys(v)) { const c = clone(props); delete c[k][f]; yield [`omission-${kind(`${k}.${f}`)}`, withProps(template, id, c)]; }
    if (Array.isArray(v)) {
      for (const [i, x] of v.entries()) {
        if (!isObj(x) || intrinsic(x)) continue;
        for (const f of Object.keys(x)) { const c = clone(props); delete c[k][i][f]; yield [`omission-${kind(`${k}[].${f}`)}`, withProps(template, id, c)]; }
      }
      if (v.length) { const c = clone(props); c[k].push(clone(v[0])); yield [`duplication-${kind(k)}`, withProps(template, id, c)]; }
    }
  }
  if (r.Type === ASG && isObj(props.MixedInstancesPolicy)) {
    for (const [p, vals] of Object.entries(MIXED)) {
      for (const v of vals) {
        const c = clone(props); setPath(c.MixedInstancesPolicy, p, v);
        yield [`value-${kind(`MixedInstancesPolicy.${p}`)}`, withProps(template, id, c)];
      }
    }
    const lts = getPath(props.MixedInstancesPolicy, 'LaunchTemplate.LaunchTemplateSpecification');
    if (lts) { const c = clone(props); c.LaunchTemplate = clone(lts); yield ['kind-swap', withProps(template, id, c)]; }
  }
  if (r.Type === ASG && isObj(props.LaunchTemplate) && props.MixedInstancesPolicy === undefined) {
    // 起動テンプレート -> MixedInstancesPolicy（同じテンプレートを指す）
    const c = clone(props);
    delete c.LaunchTemplate;
    c.MixedInstancesPolicy = { LaunchTemplate: { LaunchTemplateSpecification: clone(props.LaunchTemplate), Overrides: [{ InstanceType: 't3.micro' }, { InstanceType: 't3.small' }] } };
    yield ['kind-swap', withProps(template, id, c)];
    const both = clone(props); both.MixedInstancesPolicy = c.MixedInstancesPolicy;
    yield ['kind-swap', withProps(template, id, both)];
  }
  if (r.Type === ASG) {
    // 通知: テンプレートに SNS トピックが無ければ足す
    const topic = idsOf(template, TOPIC)[0] ?? 'MutTopic';
    const base = topic === 'MutTopic' ? { ...clone(template), Resources: { ...clone(template.Resources), MutTopic: { Type: TOPIC } } } : template;
    const types = [['autoscaling:EC2_INSTANCE_LAUNCH'], ['autoscaling:TEST_NOTIFICATION'], ['autoscaling:EC2_INSTANCE_LAUNCH', 'autoscaling:EC2_INSTANCE_TERMINATE_ERROR'],
      ['autoscaling:Foo'], ['EC2_INSTANCE_LAUNCH'], [], ['autoscaling:EC2_INSTANCE_LAUNCHING']];
    for (const nt of types) {
      yield ['notification', withProps(base, id, { ...props, NotificationConfigurations: [{ TopicARN: { Ref: topic }, NotificationTypes: nt }] })];
    }
    yield ['notification', withProps(base, id, { ...props, NotificationConfigurations: tags(11, () => ({ TopicARN: { Ref: topic }, NotificationTypes: ['autoscaling:EC2_INSTANCE_LAUNCH'] })) })];
    yield ['notification', withProps(base, id, { ...props, NotificationConfigurations: [{ TopicARN: { 'Fn::Sub': 'arn:aws:sns:us-west-2:${AWS::AccountId}:x' }, NotificationTypes: ['autoscaling:EC2_INSTANCE_LAUNCH'] }] })];
    yield ['notification', withProps(base, id, { ...props, NotificationConfigurations: [{ NotificationTypes: ['autoscaling:EC2_INSTANCE_LAUNCH'] }] })];
    yield ['notification', withProps(base, id, { ...props, NotificationConfiguration: { TopicARN: { Ref: topic }, NotificationTypes: ['autoscaling:EC2_INSTANCE_LAUNCH'] } })];
  }
}

/** リソースを足す変異（同じ形のもう 1 つ: 名前・開始時刻の重複、2 つ目のポリシー・フック・ウォームプール）。 */
function* gAdded(template: any): Iterable<Mutant> {
  const add = (kind: string, extra: Record<string, any>): Mutant => {
    const t = clone(template);
    Object.assign(t.Resources, clone(extra));
    return [kind, t];
  };
  for (const type of [POLICY, SCHED, HOOK, WP]) {
    for (const id of idsOf(template, type)) yield add(`added-${type.slice(AS.length)}`, { [`${id}Copy`]: clone(template.Resources[id]) });
  }
  for (const id of idsOf(template, SCHED)) {
    const r = clone(template.Resources[id]);
    if (r.Properties.StartTime !== undefined) { r.Properties.StartTime = '2099-02-01T00:00:00Z'; yield add('added-ScheduledAction', { [`${id}Next`]: r }); }
  }
  for (const id of idsOf(template, HOOK)) {
    const r = clone(template.Resources[id]);
    if (r.Properties.LifecycleHookName !== undefined) { r.Properties.LifecycleHookName = `${r.Properties.LifecycleHookName}2`; yield add('added-LifecycleHook', { [`${id}Next`]: r }); }
    const s = clone(template.Resources[id]);
    s.Properties.LifecycleTransition = s.Properties.LifecycleTransition === TERMINATING ? LAUNCHING : TERMINATING;
    yield add('added-LifecycleHook', { [`${id}Other`]: s });
  }
  const g = idsOf(template, ASG)[0];
  if (g) {
    const ref = { Ref: g };
    if (!idsOf(template, WP).length) yield add('added-WarmPool', { MutWarmPool: { Type: WP, Properties: { AutoScalingGroupName: ref, MinSize: 0, MaxGroupPreparedCapacity: 1 } } });
    if (!idsOf(template, POLICY).length) {
      yield add('added-ScalingPolicy', { MutPolicy: { Type: POLICY, Properties: { AutoScalingGroupName: ref, PolicyType: 'TargetTrackingScaling',
        TargetTrackingConfiguration: { PredefinedMetricSpecification: { PredefinedMetricType: 'ASGAverageCPUUtilization' }, TargetValue: 50 } } } });
    }
    if (!idsOf(template, SCHED).length) {
      yield add('added-ScheduledAction', { MutSched: { Type: SCHED, Properties: { AutoScalingGroupName: ref, DesiredCapacity: 0, Recurrence: '0 9 * * *' } } });
    }
  }
}

/** ルールの meta.yaml#resourceTypes の最初（変異を細かく当てるリソースタイプ）。読めなければ AutoScalingGroup。 */
export function primaryType(ruleId: string): string {
  try {
    const meta = fs.readFileSync(path.join(__dirname, '..', '..', 'rules', 'autoscaling', ruleId, 'meta.yaml'), 'utf8');
    const m = /resourceTypes:\s*\[?\s*([A-Za-z:]+)/.exec(meta);
    if (m && JUDGED.includes(m[1])) return m[1];
  } catch { /* 既定 */ }
  return ASG;
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-asg-';

export const autoscaling: ApiFamily = {
  name: 'autoscaling',
  resourceTypes: TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  translationLoss: {},
  notApplicable: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const res = pass.Resources ?? {};
    const primary = primaryType(ruleId);
    const ids = Object.keys(res).filter((k) => JUDGED.includes(res[k].Type)).sort();
    for (const id of ids) yield* gResource(pass, id, res[id].Type === primary);
    yield* gAdded(pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const res: Resources = template.Resources ?? {};
    for (const [id, r] of Object.entries<any>(res)) {
      // 起動テンプレートの中身は外さない（ImageId を外しても通るエミュレータの既知の差 aws/aws-emulator#279 に流れるだけ）
      if (!JUDGED.includes(r.Type)) continue;
      const props = r.Properties ?? {};
      for (const k of Object.keys(props)) {
        if (KEEP.has(k)) continue;
        const n = clone(props); delete n[k]; yield [`remove ${id}.${k}`, withProps(template, id, n)];
      }
      for (const [k, v] of Object.entries(props)) {
        if (Array.isArray(v) && v.length > 1) {
          for (let i = 0; i < v.length; i++) { const n = clone(props); n[k].splice(i, 1); yield [`remove ${id}.${k}[${i}]`, withProps(template, id, n)]; }
        }
        if (!isObj(v) || intrinsic(v)) continue;
        for (const f of Object.keys(v)) { const n = clone(props); delete n[k][f]; yield [`remove ${id}.${k}.${f}`, withProps(template, id, n)]; }
      }
    }
    // ほかの論理 ID から参照されていないリソースを外す（判定対象の最後の 1 つは残す）
    for (const id of Object.keys(res)) {
      const others = { ...res }; delete others[id];
      const s = JSON.stringify(others);
      if (s.includes(`"${id}"`) || s.includes(`\${${id}`)) continue;
      if (JUDGED.includes(res[id].Type) && Object.values(others).filter((x: any) => JUDGED.includes(x.Type)).length === 0) continue;
      const t = clone(template); delete t.Resources[id];
      yield [`remove resource ${id}`, t];
    }
  },
  focus: (template) => {
    try {
      return toApiInput(template).filter((s) => s.judged);
    } catch {
      return Object.fromEntries(Object.entries<any>(template?.Resources ?? {}).filter(([, r]) => JUDGED.includes(r?.Type)).map(([id, r]) => [id, r.Properties]));
    }
  },
};
