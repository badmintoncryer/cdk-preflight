/**
 * emulator-sweep の CloudTrail ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを参照の順に API で作る:
 *   AWS::CloudTrail::Trail          -> CreateTrail（KMSKeyId -> KmsKeyId、Tags -> TagsList、TrailName を省けば生成名）、
 *                                      EventSelectors / AdvancedEventSelectors があれば PutEventSelectors、
 *                                      InsightSelectors があれば PutInsightSelectors、AggregationConfigurations があれば
 *                                      PutEventConfiguration、IsLogging が true なら StartLogging（CloudFormation のハンドラと同じ順）
 *   AWS::CloudTrail::EventDataStore -> CreateEventDataStore（IngestionEnabled -> StartIngestion、Tags -> TagsList）、
 *                                      MaxEventSize / ContextKeySelectors があれば PutEventConfiguration、
 *                                      InsightSelectors / InsightsDestination があれば PutInsightSelectors、
 *                                      FederationEnabled が true なら EnableFederation（FederationRoleArn）
 *   AWS::CloudTrail::Channel        -> CreateChannel
 *   AWS::CloudTrail::ResourcePolicy -> PutResourcePolicy（オブジェクトの ResourcePolicy は JSON 文字列に）
 *   AWS::CloudTrail::Dashboard      -> CreateDashboard（Tags -> TagsList）
 * 読み戻し: GetTrail / GetEventSelectors / GetInsightSelectors / GetTrailStatus、GetEventDataStore / GetEventConfiguration、
 * GetChannel、GetResourcePolicy（JSON として比べる）、GetDashboard。送った葉が同じ値で戻るかだけを見る。
 *
 * 前提リソース（テンプレートにあれば、エミュレータの中に作る。どれかが失敗したら inconclusive）:
 *   AWS::S3::Bucket（プロパティ無し、生成名）/ AWS::S3::BucketPolicy -> PutBucketPolicy、
 *   AWS::Logs::LogGroup -> CreateLogGroup（+ PutRetentionPolicy）、AWS::IAM::Role -> CreateRole + PutRolePolicy + AttachRolePolicy、
 *   AWS::KMS::Key -> CreateKey（同じ入力のキーは接続ごとに使い回す。エミュレータの KMS は 500 個まで）、
 *   AWS::SNS::Topic / TopicPolicy / Subscription、AWS::SQS::Queue / QueuePolicy。
 * bench のプローブ（Custom::CdkpfProbe と、その ServiceToken が指す Lambda 関数と、その関数だけが使う実行ロール）は外す:
 * CloudTrail のテンプレートではバケットを削除時に空にするだけで、作成時の検証には関わらない。
 *
 * 作る順: 参照（Ref / GetAtt / Sub）と DependsOn に従い、その中で CloudTrail のリソースを「作れるようになったらすぐ」作る。
 * CloudFormation は依存の無いリソースを並べて作るので、DependsOn の無いトレイルはバケットポリシーより先に作られ得る
 * （pf-cloudtrail-trail-s3-bucket-policy-missing の fail はそれで落ちた）。この順はその競争の負け側を再現する。
 *
 * 名前: 前提リソースの名前は呼び出しごとの乱数名。エミュレータは削除したイベントデータストアの名前をふさいだままにする
 * （1.0.1111 で実測）ので、イベントデータストア・チャネル・ダッシュボードの書かれた名前は英数字だけ乱数に替えて送る
 * （長さ・記号・英字と数字の別は保つので、名前の形の検証はそのまま効く）。トレイルの名前は書かれたとおりに送る（削除で空く）。
 * 擬似パラメータはエミュレータのアカウント（000000000000）と us-east-1。未知のプロパティ・ほかのリソースタイプ・
 * ほかの組み込み関数は MapperError（黙って捨てない）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as ct from '@aws-sdk/client-cloudtrail';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as cwl from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as iam from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateKeyCommand, KMSClient } from '@aws-sdk/client-kms';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as s3 from '@aws-sdk/client-s3';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as sns from '@aws-sdk/client-sns';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as sqs from '@aws-sdk/client-sqs';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const NS = 'AWS::CloudTrail::';

export type Kind = 'trail' | 'eds' | 'channel' | 'resourcepolicy' | 'dashboard'
| 'bucket' | 'bucketpolicy' | 'loggroup' | 'role' | 'kmskey' | 'topic' | 'topicpolicy' | 'subscription' | 'queue' | 'queuepolicy';

export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Trail`]: 'trail',
  [`${NS}EventDataStore`]: 'eds',
  [`${NS}Channel`]: 'channel',
  [`${NS}ResourcePolicy`]: 'resourcepolicy',
  [`${NS}Dashboard`]: 'dashboard',
  'AWS::S3::Bucket': 'bucket',
  'AWS::S3::BucketPolicy': 'bucketpolicy',
  'AWS::Logs::LogGroup': 'loggroup',
  'AWS::IAM::Role': 'role',
  'AWS::KMS::Key': 'kmskey',
  'AWS::SNS::Topic': 'topic',
  'AWS::SNS::TopicPolicy': 'topicpolicy',
  'AWS::SNS::Subscription': 'subscription',
  'AWS::SQS::Queue': 'queue',
  'AWS::SQS::QueuePolicy': 'queuepolicy',
};
const CT_KINDS: readonly Kind[] = ['trail', 'eds', 'channel', 'resourcepolicy', 'dashboard'];
export const isCloudTrail = (k: Kind | undefined) => k !== undefined && CT_KINDS.includes(k);
const PROBE = 'Custom::CdkpfProbe';
const LAMBDA = 'AWS::Lambda::Function';

/** 呼び出し時に置き換える値（生成名・作ったリソースの ARN / ID）。 */
export const nameToken = (id: string) => `\${cdkpf:name:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
export const keyIdToken = (id: string) => `\${cdkpf:keyid:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(name|arn|keyid):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}
function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}
function list(v: unknown, where: string): any[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v;
}
function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}
function num(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}
function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}
const strs = (v: unknown, where: string) => list(v, where).map((x, i) => str(x, `${where}[${i}]`));
const policyJson = (v: unknown, where: string) => (typeof v === 'string' ? v : JSON.stringify(obj(v, where)));
function tagList(v: unknown, where: string): { Key: string; Value: string }[] {
  return list(v, where).map((t, i) => {
    const o = obj(t, `${where}[${i}]`);
    only(o, ['Key', 'Value'], `${where}[${i}]`);
    return { Key: str(o.Key, `${where}[${i}].Key`), Value: str(o.Value, `${where}[${i}].Value`) };
  });
}

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** Ref（attr 無し）/ GetAtt の値。テンプレートに無い・写せない属性なら undefined。 */
function refValue(resources: Record<string, any>, id: string, attr: string | undefined): string | undefined {
  const kind = KIND_OF[resources[id]?.Type];
  const p = isObj(resources[id]?.Properties) ? resources[id].Properties : {};
  switch (kind) {
    case 'bucket':
      return attr === undefined ? nameToken(id) : attr === 'Arn' ? `arn:aws:s3:::${nameToken(id)}` : undefined;
    case 'loggroup':
      return attr === undefined ? nameToken(id) : attr === 'Arn' ? `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:${nameToken(id)}:*` : undefined;
    case 'role':
      return attr === undefined ? nameToken(id) : attr === 'Arn' ? `arn:aws:iam::${EMULATOR_ACCOUNT}:role/${nameToken(id)}` : undefined;
    case 'kmskey':
      return attr === undefined || attr === 'KeyId' ? keyIdToken(id) : attr === 'Arn' ? arnToken(id) : undefined;
    case 'topic':
      return attr === undefined || attr === 'TopicArn' ? `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:${nameToken(id)}` : attr === 'TopicName' ? nameToken(id) : undefined;
    case 'queue':
      return attr === undefined || attr === 'QueueUrl' ? arnToken(id) : attr === 'Arn' ? `arn:aws:sqs:${REGION}:${EMULATOR_ACCOUNT}:${nameToken(id)}` : attr === 'QueueName' ? nameToken(id) : undefined;
    case 'trail': {
      const n = p.TrailName === undefined ? nameToken(id) : typeof p.TrailName === 'string' ? p.TrailName : undefined;
      if (n === undefined) return undefined;
      return attr === undefined ? n : attr === 'Arn' ? `arn:aws:cloudtrail:${REGION}:${EMULATOR_ACCOUNT}:trail/${n}` : undefined;
    }
    case 'eds':
      return attr === undefined || attr === 'EventDataStoreArn' ? arnToken(id) : undefined;
    case 'channel':
      return attr === undefined || attr === 'ChannelArn' ? arnToken(id) : undefined;
    case 'dashboard':
      return attr === undefined || attr === 'DashboardArn' ? arnToken(id) : undefined;
    default:
      return undefined;
  }
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? refValue(resources, v.Ref, undefined) : undefined;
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
      const r = i < 0 ? refValue(resources, name, undefined) : refValue(resources, name.slice(0, i), name.slice(i + 1));
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], resources, `${where}.Fn::Join`);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((x, i) => { if (typeof x !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return x; }).join(j[0]);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- CloudTrail mappers

const OPERATORS = ['Equals', 'StartsWith', 'EndsWith', 'NotEquals', 'NotStartsWith', 'NotEndsWith'] as const;

function advancedSelectors(v: unknown, where: string): Record<string, unknown>[] {
  return list(v, where).map((s, i) => {
    const w = `${where}[${i}]`;
    const o = obj(s, w);
    only(o, ['Name', 'FieldSelectors'], w);
    const out: Record<string, unknown> = {};
    if (o.Name !== undefined) out.Name = str(o.Name, `${w}.Name`);
    if (o.FieldSelectors !== undefined) {
      out.FieldSelectors = list(o.FieldSelectors, `${w}.FieldSelectors`).map((f, j) => {
        const wf = `${w}.FieldSelectors[${j}]`;
        const fo = obj(f, wf);
        only(fo, ['Field', ...OPERATORS], wf);
        const fs: Record<string, unknown> = {};
        if (fo.Field !== undefined) fs.Field = str(fo.Field, `${wf}.Field`);
        for (const op of OPERATORS) if (fo[op] !== undefined) fs[op] = strs(fo[op], `${wf}.${op}`);
        return fs;
      });
    }
    return out;
  });
}

function eventSelectors(v: unknown, where: string): Record<string, unknown>[] {
  return list(v, where).map((s, i) => {
    const w = `${where}[${i}]`;
    const o = obj(s, w);
    only(o, ['DataResources', 'IncludeManagementEvents', 'ReadWriteType', 'ExcludeManagementEventSources'], w);
    const out: Record<string, unknown> = {};
    if (o.ReadWriteType !== undefined) out.ReadWriteType = str(o.ReadWriteType, `${w}.ReadWriteType`);
    if (o.IncludeManagementEvents !== undefined) out.IncludeManagementEvents = bool(o.IncludeManagementEvents, `${w}.IncludeManagementEvents`);
    if (o.ExcludeManagementEventSources !== undefined) out.ExcludeManagementEventSources = strs(o.ExcludeManagementEventSources, `${w}.ExcludeManagementEventSources`);
    if (o.DataResources !== undefined) {
      out.DataResources = list(o.DataResources, `${w}.DataResources`).map((d, j) => {
        const wd = `${w}.DataResources[${j}]`;
        const dob = obj(d, wd);
        only(dob, ['Type', 'Values'], wd);
        const dr: Record<string, unknown> = {};
        if (dob.Type !== undefined) dr.Type = str(dob.Type, `${wd}.Type`);
        if (dob.Values !== undefined) dr.Values = strs(dob.Values, `${wd}.Values`);
        return dr;
      });
    }
    return out;
  });
}

function insightSelectors(v: unknown, where: string, withCategories: boolean): Record<string, unknown>[] {
  return list(v, where).map((s, i) => {
    const w = `${where}[${i}]`;
    const o = obj(s, w);
    only(o, withCategories ? ['InsightType', 'EventCategories'] : ['InsightType'], w);
    const out: Record<string, unknown> = {};
    if (o.InsightType !== undefined) out.InsightType = str(o.InsightType, `${w}.InsightType`);
    if (o.EventCategories !== undefined) out.EventCategories = strs(o.EventCategories, `${w}.EventCategories`);
    return out;
  });
}

/** 1 つのリソースを作るための API 呼び出しの並び（最初が作成、残りは作成後の設定）。 */
export interface Step { readonly op: string; readonly input: Record<string, unknown> }

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly steps: Step[];
  /** 名前を呼び出しごとに乱数化する（書かれた名前の英数字だけ替える）。 */
  readonly rerandomizeName?: boolean;
  /** 先に作るもの（参照と DependsOn）。 */
  readonly deps: string[];
}

const TRAIL_PROPS = ['TrailName', 'S3BucketName', 'S3KeyPrefix', 'SnsTopicName', 'IncludeGlobalServiceEvents', 'IsMultiRegionTrail',
  'EnableLogFileValidation', 'CloudWatchLogsLogGroupArn', 'CloudWatchLogsRoleArn', 'KMSKeyId', 'IsOrganizationTrail', 'Tags',
  'RecursiveLogging', 'IsLogging', 'EventSelectors', 'AdvancedEventSelectors', 'InsightSelectors', 'AggregationConfigurations'];

function mapTrail(p: Record<string, any>, where: string, id: string): Step[] {
  only(p, TRAIL_PROPS, where);
  const name = p.TrailName === undefined ? nameToken(id) : str(p.TrailName, `${where}.TrailName`);
  const create: Record<string, unknown> = { Name: name };
  for (const k of ['S3BucketName', 'S3KeyPrefix', 'SnsTopicName', 'CloudWatchLogsLogGroupArn', 'CloudWatchLogsRoleArn']) {
    if (p[k] !== undefined) create[k] = str(p[k], `${where}.${k}`);
  }
  if (p.KMSKeyId !== undefined) create.KmsKeyId = str(p.KMSKeyId, `${where}.KMSKeyId`);
  for (const k of ['IncludeGlobalServiceEvents', 'IsMultiRegionTrail', 'EnableLogFileValidation', 'IsOrganizationTrail', 'RecursiveLogging']) {
    if (p[k] !== undefined) create[k] = bool(p[k], `${where}.${k}`);
  }
  if (p.Tags !== undefined) create.TagsList = tagList(p.Tags, `${where}.Tags`);
  const steps: Step[] = [{ op: 'CreateTrail', input: create }];
  if (p.EventSelectors !== undefined || p.AdvancedEventSelectors !== undefined) {
    const sel: Record<string, unknown> = { TrailName: name };
    if (p.EventSelectors !== undefined) sel.EventSelectors = eventSelectors(p.EventSelectors, `${where}.EventSelectors`);
    if (p.AdvancedEventSelectors !== undefined) sel.AdvancedEventSelectors = advancedSelectors(p.AdvancedEventSelectors, `${where}.AdvancedEventSelectors`);
    steps.push({ op: 'PutEventSelectors', input: sel });
  }
  if (p.InsightSelectors !== undefined) {
    steps.push({ op: 'PutInsightSelectors', input: { TrailName: name, InsightSelectors: insightSelectors(p.InsightSelectors, `${where}.InsightSelectors`, true) } });
  }
  if (p.AggregationConfigurations !== undefined) {
    const ac = list(p.AggregationConfigurations, `${where}.AggregationConfigurations`).map((a, i) => {
      const w = `${where}.AggregationConfigurations[${i}]`;
      const o = obj(a, w);
      only(o, ['EventCategory', 'Templates'], w);
      const out: Record<string, unknown> = {};
      if (o.EventCategory !== undefined) out.EventCategory = str(o.EventCategory, `${w}.EventCategory`);
      if (o.Templates !== undefined) out.Templates = strs(o.Templates, `${w}.Templates`);
      return out;
    });
    steps.push({ op: 'PutEventConfiguration', input: { TrailName: name, AggregationConfigurations: ac } });
  }
  if (p.IsLogging === undefined) throw new MapperError(`${where}.IsLogging: required by CloudFormation`);
  if (bool(p.IsLogging, `${where}.IsLogging`)) steps.push({ op: 'StartLogging', input: { Name: name } });
  return steps;
}

const EDS_PROPS = ['Name', 'AdvancedEventSelectors', 'MultiRegionEnabled', 'OrganizationEnabled', 'RetentionPeriod', 'TerminationProtectionEnabled',
  'Tags', 'KmsKeyId', 'IngestionEnabled', 'BillingMode', 'MaxEventSize', 'ContextKeySelectors', 'InsightSelectors', 'InsightsDestination',
  'FederationEnabled', 'FederationRoleArn'];

function mapEds(p: Record<string, any>, where: string, id: string): Step[] {
  only(p, EDS_PROPS, where);
  const create: Record<string, unknown> = { Name: p.Name === undefined ? nameToken(id) : str(p.Name, `${where}.Name`) };
  if (p.AdvancedEventSelectors !== undefined) create.AdvancedEventSelectors = advancedSelectors(p.AdvancedEventSelectors, `${where}.AdvancedEventSelectors`);
  for (const k of ['MultiRegionEnabled', 'OrganizationEnabled', 'TerminationProtectionEnabled']) if (p[k] !== undefined) create[k] = bool(p[k], `${where}.${k}`);
  if (p.IngestionEnabled !== undefined) create.StartIngestion = bool(p.IngestionEnabled, `${where}.IngestionEnabled`);
  if (p.RetentionPeriod !== undefined) create.RetentionPeriod = num(p.RetentionPeriod, `${where}.RetentionPeriod`);
  for (const k of ['KmsKeyId', 'BillingMode']) if (p[k] !== undefined) create[k] = str(p[k], `${where}.${k}`);
  if (p.Tags !== undefined) create.TagsList = tagList(p.Tags, `${where}.Tags`);
  const steps: Step[] = [{ op: 'CreateEventDataStore', input: create }];
  const arn = arnToken(id);
  if (p.MaxEventSize !== undefined || p.ContextKeySelectors !== undefined) {
    const ec: Record<string, unknown> = { EventDataStore: arn };
    if (p.MaxEventSize !== undefined) ec.MaxEventSize = str(p.MaxEventSize, `${where}.MaxEventSize`);
    if (p.ContextKeySelectors !== undefined) {
      ec.ContextKeySelectors = list(p.ContextKeySelectors, `${where}.ContextKeySelectors`).map((c, i) => {
        const w = `${where}.ContextKeySelectors[${i}]`;
        const o = obj(c, w);
        only(o, ['Type', 'Equals'], w);
        const out: Record<string, unknown> = {};
        if (o.Type !== undefined) out.Type = str(o.Type, `${w}.Type`);
        if (o.Equals !== undefined) out.Equals = strs(o.Equals, `${w}.Equals`);
        return out;
      });
    }
    steps.push({ op: 'PutEventConfiguration', input: ec });
  }
  if (p.InsightSelectors !== undefined || p.InsightsDestination !== undefined) {
    const is: Record<string, unknown> = { EventDataStore: arn, InsightSelectors: p.InsightSelectors === undefined ? [] : insightSelectors(p.InsightSelectors, `${where}.InsightSelectors`, false) };
    if (p.InsightsDestination !== undefined) is.InsightsDestination = str(p.InsightsDestination, `${where}.InsightsDestination`);
    steps.push({ op: 'PutInsightSelectors', input: is });
  }
  if (p.FederationEnabled !== undefined && bool(p.FederationEnabled, `${where}.FederationEnabled`)) {
    const fr: Record<string, unknown> = { EventDataStore: arn };
    if (p.FederationRoleArn !== undefined) fr.FederationRoleArn = str(p.FederationRoleArn, `${where}.FederationRoleArn`);
    steps.push({ op: 'EnableFederation', input: fr });
  } else if (p.FederationRoleArn !== undefined) {
    str(p.FederationRoleArn, `${where}.FederationRoleArn`); // 連携を有効にしないロールは CloudFormation も API に送らない
  }
  return steps;
}

function mapChannel(p: Record<string, any>, where: string, id: string): Step[] {
  only(p, ['Name', 'Source', 'Destinations', 'Tags'], where);
  const input: Record<string, unknown> = { Name: p.Name === undefined ? nameToken(id) : str(p.Name, `${where}.Name`) };
  if (p.Source !== undefined) input.Source = str(p.Source, `${where}.Source`);
  if (p.Destinations !== undefined) {
    input.Destinations = list(p.Destinations, `${where}.Destinations`).map((d, i) => {
      const w = `${where}.Destinations[${i}]`;
      const o = obj(d, w);
      only(o, ['Type', 'Location'], w);
      const out: Record<string, unknown> = {};
      if (o.Type !== undefined) out.Type = str(o.Type, `${w}.Type`);
      if (o.Location !== undefined) out.Location = str(o.Location, `${w}.Location`);
      return out;
    });
  }
  if (p.Tags !== undefined) input.Tags = tagList(p.Tags, `${where}.Tags`);
  return [{ op: 'CreateChannel', input }];
}

function mapResourcePolicy(p: Record<string, any>, where: string): Step[] {
  only(p, ['ResourceArn', 'ResourcePolicy'], where);
  const input: Record<string, unknown> = {};
  if (p.ResourceArn !== undefined) input.ResourceArn = str(p.ResourceArn, `${where}.ResourceArn`);
  if (p.ResourcePolicy !== undefined) input.ResourcePolicy = policyJson(p.ResourcePolicy, `${where}.ResourcePolicy`);
  return [{ op: 'PutResourcePolicy', input }];
}

function mapDashboard(p: Record<string, any>, where: string, id: string): Step[] {
  only(p, ['Name', 'Widgets', 'RefreshSchedule', 'TerminationProtectionEnabled', 'Tags'], where);
  const input: Record<string, unknown> = { Name: p.Name === undefined ? nameToken(id) : str(p.Name, `${where}.Name`) };
  if (p.Widgets !== undefined) {
    input.Widgets = list(p.Widgets, `${where}.Widgets`).map((x, i) => {
      const w = `${where}.Widgets[${i}]`;
      const o = obj(x, w);
      only(o, ['QueryStatement', 'QueryParameters', 'ViewProperties'], w);
      const out: Record<string, unknown> = {};
      if (o.QueryStatement !== undefined) out.QueryStatement = str(o.QueryStatement, `${w}.QueryStatement`);
      if (o.QueryParameters !== undefined) out.QueryParameters = strs(o.QueryParameters, `${w}.QueryParameters`);
      if (o.ViewProperties !== undefined) {
        const vp = obj(o.ViewProperties, `${w}.ViewProperties`);
        out.ViewProperties = Object.fromEntries(Object.entries(vp).map(([k, x2]) => [k, str(x2, `${w}.ViewProperties.${k}`)]));
      }
      return out;
    });
  }
  if (p.RefreshSchedule !== undefined) {
    const w = `${where}.RefreshSchedule`;
    const o = obj(p.RefreshSchedule, w);
    only(o, ['Frequency', 'TimeOfDay', 'Status'], w);
    const rs: Record<string, unknown> = {};
    if (o.Frequency !== undefined) {
      const f = obj(o.Frequency, `${w}.Frequency`);
      only(f, ['Unit', 'Value'], `${w}.Frequency`);
      const fr: Record<string, unknown> = {};
      if (f.Unit !== undefined) fr.Unit = str(f.Unit, `${w}.Frequency.Unit`);
      if (f.Value !== undefined) fr.Value = num(f.Value, `${w}.Frequency.Value`);
      rs.Frequency = fr;
    }
    if (o.TimeOfDay !== undefined) rs.TimeOfDay = str(o.TimeOfDay, `${w}.TimeOfDay`);
    if (o.Status !== undefined) rs.Status = str(o.Status, `${w}.Status`);
    input.RefreshSchedule = rs;
  }
  if (p.TerminationProtectionEnabled !== undefined) input.TerminationProtectionEnabled = bool(p.TerminationProtectionEnabled, `${where}.TerminationProtectionEnabled`);
  if (p.Tags !== undefined) input.TagsList = tagList(p.Tags, `${where}.Tags`);
  return [{ op: 'CreateDashboard', input }];
}

// ---------------------------------------------------------------- prerequisite mappers

function mapSupport(kind: Kind, p: Record<string, any>, where: string, id: string): Step[] {
  switch (kind) {
    case 'bucket':
      only(p, [], where);
      return [{ op: 'CreateBucket', input: { Bucket: nameToken(id) } }];
    case 'bucketpolicy':
      only(p, ['Bucket', 'PolicyDocument'], where);
      return [{ op: 'PutBucketPolicy', input: { Bucket: str(p.Bucket, `${where}.Bucket`), Policy: policyJson(p.PolicyDocument, `${where}.PolicyDocument`) } }];
    case 'loggroup': {
      only(p, ['RetentionInDays'], where);
      const steps: Step[] = [{ op: 'CreateLogGroup', input: { logGroupName: nameToken(id) } }];
      if (p.RetentionInDays !== undefined) steps.push({ op: 'PutRetentionPolicy', input: { logGroupName: nameToken(id), retentionInDays: num(p.RetentionInDays, `${where}.RetentionInDays`) } });
      return steps;
    }
    case 'role': {
      only(p, ['AssumeRolePolicyDocument', 'Policies', 'ManagedPolicyArns'], where);
      const steps: Step[] = [{ op: 'CreateRole', input: { RoleName: nameToken(id), AssumeRolePolicyDocument: policyJson(p.AssumeRolePolicyDocument, `${where}.AssumeRolePolicyDocument`) } }];
      for (const [i, pol] of (p.Policies === undefined ? [] : list(p.Policies, `${where}.Policies`)).entries()) {
        const o = obj(pol, `${where}.Policies[${i}]`);
        only(o, ['PolicyName', 'PolicyDocument'], `${where}.Policies[${i}]`);
        steps.push({ op: 'PutRolePolicy', input: { RoleName: nameToken(id), PolicyName: str(o.PolicyName, `${where}.Policies[${i}].PolicyName`), PolicyDocument: policyJson(o.PolicyDocument, `${where}.Policies[${i}].PolicyDocument`) } });
      }
      for (const a of p.ManagedPolicyArns === undefined ? [] : strs(p.ManagedPolicyArns, `${where}.ManagedPolicyArns`)) steps.push({ op: 'AttachRolePolicy', input: { RoleName: nameToken(id), PolicyArn: a } });
      return steps;
    }
    case 'kmskey': {
      only(p, ['Description', 'KeyPolicy', 'PendingWindowInDays', 'KeySpec', 'KeyUsage'], where);
      const input: Record<string, unknown> = {};
      if (p.Description !== undefined) input.Description = str(p.Description, `${where}.Description`);
      if (p.KeySpec !== undefined) input.KeySpec = str(p.KeySpec, `${where}.KeySpec`);
      if (p.KeyUsage !== undefined) input.KeyUsage = str(p.KeyUsage, `${where}.KeyUsage`);
      if (p.KeyPolicy !== undefined) input.Policy = policyJson(p.KeyPolicy, `${where}.KeyPolicy`);
      if (p.PendingWindowInDays !== undefined) num(p.PendingWindowInDays, `${where}.PendingWindowInDays`);
      return [{ op: 'CreateKey', input }];
    }
    case 'topic': {
      only(p, ['KmsMasterKeyId'], where);
      const attrs: Record<string, string> = {};
      if (p.KmsMasterKeyId !== undefined) attrs.KmsMasterKeyId = str(p.KmsMasterKeyId, `${where}.KmsMasterKeyId`);
      return [{ op: 'CreateTopic', input: { Name: nameToken(id), ...(Object.keys(attrs).length ? { Attributes: attrs } : {}) } }];
    }
    case 'topicpolicy':
      only(p, ['Topics', 'PolicyDocument'], where);
      return strs(p.Topics, `${where}.Topics`).map((t) => ({ op: 'SetTopicAttributes', input: { TopicArn: t, AttributeName: 'Policy', AttributeValue: policyJson(p.PolicyDocument, `${where}.PolicyDocument`) } }));
    case 'subscription': {
      only(p, ['Protocol', 'Endpoint', 'TopicArn', 'RawMessageDelivery'], where);
      const input: Record<string, unknown> = { TopicArn: str(p.TopicArn, `${where}.TopicArn`), Protocol: str(p.Protocol, `${where}.Protocol`), ReturnSubscriptionArn: true };
      if (p.Endpoint !== undefined) input.Endpoint = str(p.Endpoint, `${where}.Endpoint`);
      if (p.RawMessageDelivery !== undefined) input.Attributes = { RawMessageDelivery: String(bool(p.RawMessageDelivery, `${where}.RawMessageDelivery`)) };
      return [{ op: 'Subscribe', input }];
    }
    case 'queue': {
      only(p, ['SqsManagedSseEnabled'], where);
      const attrs: Record<string, string> = {};
      if (p.SqsManagedSseEnabled !== undefined) attrs.SqsManagedSseEnabled = String(bool(p.SqsManagedSseEnabled, `${where}.SqsManagedSseEnabled`));
      return [{ op: 'CreateQueue', input: { QueueName: nameToken(id), ...(Object.keys(attrs).length ? { Attributes: attrs } : {}) } }];
    }
    case 'queuepolicy':
      only(p, ['Queues', 'PolicyDocument'], where);
      return strs(p.Queues, `${where}.Queues`).map((q) => ({ op: 'SetQueueAttributes', input: { QueueUrl: q, Attributes: { Policy: policyJson(p.PolicyDocument, `${where}.PolicyDocument`) } } }));
    default:
      throw new MapperError(`${where}: kind ${kind} is not mapped`);
  }
}

// ---------------------------------------------------------------- template -> calls

/** Properties の中の Ref / GetAtt / Fn::Sub が指す論理 ID。 */
function refsIn(v: unknown, out: Set<string> = new Set()): Set<string> {
  if (Array.isArray(v)) {
    v.forEach((x) => refsIn(x, out));
  } else if (isObj(v)) {
    for (const [k, x] of Object.entries(v)) {
      if (k === 'Ref' && typeof x === 'string') out.add(x);
      else if (k === 'Fn::GetAtt') out.add(Array.isArray(x) ? String(x[0]) : String(x).split('.')[0]);
      else if (k === 'Fn::Sub' && typeof x === 'string') for (const m of x.matchAll(/\$\{([^}.!]+)/g)) out.add(m[1]);
      else refsIn(x, out);
    }
  }
  return out;
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const where = `${logicalId}.Properties`;
  const p0 = props === undefined ? {} : obj(props, where);
  const p = resolveValue(p0, resources, where) as Record<string, any>;
  let steps: Step[];
  switch (kind) {
    case 'trail': steps = mapTrail(p, where, logicalId); break;
    case 'eds': steps = mapEds(p, where, logicalId); break;
    case 'channel': steps = mapChannel(p, where, logicalId); break;
    case 'resourcepolicy': steps = mapResourcePolicy(p, where); break;
    case 'dashboard': steps = mapDashboard(p, where, logicalId); break;
    default: steps = mapSupport(kind, p, where, logicalId);
  }
  const rerandomizeName = (kind === 'eds' || kind === 'channel' || kind === 'dashboard') && p0.Name !== undefined;
  const deps = [...refsIn(p0)].filter((d) => KIND_OF[resources[d]?.Type] !== undefined);
  return { logicalId, kind, steps, deps, ...(rerandomizeName ? { rerandomizeName } : {}) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

/** bench のプローブ（Custom::CdkpfProbe、その ServiceToken の Lambda 関数、その関数だけが使うロール）。 */
export function probeIds(resources: Record<string, any>): Set<string> {
  const out = new Set<string>();
  for (const [id, r] of Object.entries(resources)) {
    if (r?.Type !== PROBE) continue;
    out.add(id);
    const fn = [...refsIn(r.Properties?.ServiceToken)].find((x) => resources[x]?.Type === LAMBDA);
    if (fn === undefined) continue;
    out.add(fn);
    for (const role of refsIn(resources[fn].Properties?.Role)) {
      const users = Object.entries(resources).filter(([o, x]) => o !== role && refsIn(x).has(role)).map(([o]) => o);
      if (resources[role]?.Type === 'AWS::IAM::Role' && users.every((u) => u === fn)) out.add(role);
    }
  }
  return out;
}

export interface CloudTrailApiInput {
  /** 作る順。 */
  readonly calls: ResourceCall[];
}

export function toApiInput(template: any): CloudTrailApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const skip = probeIds(resources);
  const calls: ResourceCall[] = [];
  for (const id of Object.keys(resources).sort()) {
    if (skip.has(id)) continue;
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    const c = mapResource(String(r.Type), r.Properties, id, resources);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...c.deps, ...dependsOn.filter((d: unknown) => typeof d === 'string' && !skip.has(d) && KIND_OF[resources[d]?.Type] !== undefined)])];
    calls.push({ ...c, deps });
  }
  if (!calls.some((c) => isCloudTrail(c.kind))) throw new MapperError('no AWS::CloudTrail resource');
  return { calls: topoSort(calls) };
}

/**
 * 依存の順。作れるものの中では CloudTrail のリソースを先に作る（CloudFormation は依存の無いものを並べて作るので、
 * DependsOn の無いトレイルはバケットポリシーより先に作られ得る。その負け側を再現する）。
 */
function topoSort(calls: ResourceCall[]): ResourceCall[] {
  const byId = new Map(calls.map((c) => [c.logicalId, c]));
  const out: ResourceCall[] = [];
  const done = new Set<string>();
  const pending = [...calls].sort((a, b) => a.logicalId.localeCompare(b.logicalId));
  /** まだ作っていない CloudTrail リソースが（推移的に）必要とするもの。 */
  const neededByCloudTrail = (): Set<string> => {
    const need = new Set<string>();
    const walk = (id: string) => {
      for (const d of byId.get(id)?.deps ?? []) if (!need.has(d) && byId.has(d)) { need.add(d); walk(d); }
    };
    for (const c of pending) if (isCloudTrail(c.kind)) walk(c.logicalId);
    return need;
  };
  while (pending.length) {
    const ready = (c: ResourceCall) => c.deps.every((d) => done.has(d) || !byId.has(d));
    const need = neededByCloudTrail();
    let i = pending.findIndex((c) => ready(c) && isCloudTrail(c.kind));
    if (i < 0) i = pending.findIndex((c) => ready(c) && need.has(c.logicalId));
    if (i < 0) i = pending.findIndex(ready);
    if (i < 0) throw new MapperError(`circular references among ${pending.map((c) => c.logicalId).join(', ')}`);
    const [c] = pending.splice(i, 1);
    out.push(c);
    done.add(c.logicalId);
  }
  return out;
}

export interface TokenValues { name: Record<string, string>; arn: Record<string, string>; keyid: Record<string, string> }

export function replaceTokens<T>(v: T, values: TokenValues): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m, k: keyof TokenValues, id: string) => {
    const x = values[k][id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return JSON.stringify(x).slice(1, -1);
  });
  return JSON.parse(s);
}

const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = LOWER.toUpperCase();
/** 英字は同じ大小の乱数英字に、数字は乱数数字に（長さ・記号・文字種の並びは保つ）。 */
export function rerandomize(name: string): string {
  const b = randomBytes(name.length);
  return [...name].map((ch, i) => {
    if (ch >= 'a' && ch <= 'z') return LOWER[b[i] % 26];
    if (ch >= 'A' && ch <= 'Z') return UPPER[b[i] % 26];
    if (ch >= '0' && ch <= '9') return String(b[i] % 10);
    return ch;
  }).join('');
}

// ---------------------------------------------------------------- emulator call

interface Clients {
  readonly ct: ct.CloudTrailClient;
  readonly s3: s3.S3Client;
  readonly logs: cwl.CloudWatchLogsClient;
  readonly iam: iam.IAMClient;
  readonly kms: KMSClient;
  readonly sns: sns.SNSClient;
  readonly sqs: sqs.SQSClient;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const cfg = clientConfig(conn);
    c = {
      ct: new ct.CloudTrailClient(cfg),
      s3: new s3.S3Client({ ...cfg, forcePathStyle: true }),
      logs: new cwl.CloudWatchLogsClient(cfg),
      iam: new iam.IAMClient(cfg),
      kms: new KMSClient(cfg),
      sns: new sns.SNSClient(cfg),
      sqs: new sqs.SQSClient(cfg),
    };
    for (const x of Object.values(c)) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

/** KMS キーは接続ごとに入力ごと 1 つ（エミュレータの KMS は 500 個までで、待機中の削除も数える）。 */
const keyCache = new WeakMap<EmulatorConnection, Map<string, { id: string; arn: string }>>();

const hex = (n: number) => randomBytes(n).toString('hex');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** 前の呼び出しの取りこぼしを消す（トレイル・チャネル・ダッシュボード。イベントデータストアは作ったものだけ消す）。 */
async function wipe(c: Clients): Promise<void> {
  const trails = (await c.ct.send(new ct.DescribeTrailsCommand({ includeShadowTrails: false }))).trailList ?? [];
  for (const t of trails) {
    if (t.HomeRegion && t.HomeRegion !== REGION) continue;
    await c.ct.send(new ct.DeleteTrailCommand({ Name: t.TrailARN ?? t.Name })).catch(() => undefined);
  }
  const chans = (await c.ct.send(new ct.ListChannelsCommand({}))).Channels ?? [];
  for (const ch of chans) await c.ct.send(new ct.DeleteChannelCommand({ Channel: ch.ChannelArn })).catch(() => undefined);
  const dashes = (await c.ct.send(new ct.ListDashboardsCommand({ Type: 'CUSTOM' }))).Dashboards ?? [];
  for (const d of dashes) await deleteDashboard(c, String(d.DashboardArn));
}

async function deleteDashboard(c: Clients, arn: string): Promise<void> {
  await c.ct.send(new ct.UpdateDashboardCommand({ DashboardId: arn, TerminationProtectionEnabled: false })).catch(() => undefined);
  await c.ct.send(new ct.DeleteDashboardCommand({ DashboardId: arn })).catch(() => undefined);
}

async function deleteEds(c: Clients, arn: string): Promise<void> {
  await c.ct.send(new ct.UpdateEventDataStoreCommand({ EventDataStore: arn, TerminationProtectionEnabled: false })).catch(() => undefined);
  await c.ct.send(new ct.DeleteEventDataStoreCommand({ EventDataStore: arn })).catch(() => undefined);
}

const CT_COMMANDS: Record<string, new (input: any) => any> = {
  CreateTrail: ct.CreateTrailCommand,
  PutEventSelectors: ct.PutEventSelectorsCommand,
  PutInsightSelectors: ct.PutInsightSelectorsCommand,
  PutEventConfiguration: ct.PutEventConfigurationCommand,
  StartLogging: ct.StartLoggingCommand,
  CreateEventDataStore: ct.CreateEventDataStoreCommand,
  EnableFederation: ct.EnableFederationCommand,
  CreateChannel: ct.CreateChannelCommand,
  PutResourcePolicy: ct.PutResourcePolicyCommand,
  CreateDashboard: ct.CreateDashboardCommand,
};

/** 往復比較: CreateTrail の入力 -> GetTrail の Trail の形（KmsKeyId は ARN に、SnsTopicName は ARN になって戻るので外す）。 */
export function trailView(input: Record<string, any>): Record<string, unknown> {
  const v = clone(input);
  delete v.TagsList;
  delete v.KmsKeyId;
  delete v.SnsTopicName;
  delete v.RecursiveLogging;
  if (v.EnableLogFileValidation !== undefined) { v.LogFileValidationEnabled = v.EnableLogFileValidation; delete v.EnableLogFileValidation; }
  return v;
}

/** CreateEventDataStore の入力 -> GetEventDataStore の形。 */
export function edsView(input: Record<string, any>): Record<string, unknown> {
  const v = clone(input);
  delete v.TagsList;
  delete v.StartIngestion;
  delete v.KmsKeyId;
  return v;
}

async function readBack(c: Clients, r: ResourceCall, sent: Step[], arn: string | undefined): Promise<string[]> {
  const at = `${r.logicalId}.`;
  const cmp = (s: unknown, g: unknown, where = at) => subsetMismatches(canonicalJson(s), canonicalJson(g), where);
  const out: string[] = [];
  const first = sent[0].input as Record<string, any>;
  if (r.kind === 'trail') {
    const name = String(first.Name);
    const { Trail } = await c.ct.send(new ct.GetTrailCommand({ Name: name }));
    out.push(...cmp(trailView(first), Trail ?? {}));
    for (const s of sent.slice(1)) {
      const { TrailName: _t, Name: _n, ...rest } = s.input as Record<string, any>;
      if (s.op === 'PutEventSelectors') {
        const g = await c.ct.send(new ct.GetEventSelectorsCommand({ TrailName: name }));
        out.push(...cmp(rest, { EventSelectors: g.EventSelectors, AdvancedEventSelectors: g.AdvancedEventSelectors }, `${at}selectors.`));
      } else if (s.op === 'PutInsightSelectors') {
        const g = await c.ct.send(new ct.GetInsightSelectorsCommand({ TrailName: name }));
        out.push(...cmp(rest, { InsightSelectors: g.InsightSelectors }, `${at}insights.`));
      } else if (s.op === 'PutEventConfiguration') {
        const g = await c.ct.send(new ct.GetEventConfigurationCommand({ TrailName: name }));
        out.push(...cmp(rest, { AggregationConfigurations: g.AggregationConfigurations }, `${at}eventConfiguration.`));
      } else if (s.op === 'StartLogging') {
        const g = await c.ct.send(new ct.GetTrailStatusCommand({ Name: name }));
        if (g.IsLogging !== true) out.push(`${at}IsLogging: submitted true != returned ${JSON.stringify(g.IsLogging)}`);
      }
    }
  } else if (r.kind === 'eds' && arn) {
    const g = await c.ct.send(new ct.GetEventDataStoreCommand({ EventDataStore: arn }));
    out.push(...cmp(edsView(first), g));
    for (const s of sent.slice(1)) {
      const { EventDataStore: _e, ...rest } = s.input as Record<string, any>;
      if (s.op === 'PutEventConfiguration') {
        const ec = await c.ct.send(new ct.GetEventConfigurationCommand({ EventDataStore: arn }));
        out.push(...cmp(rest, { MaxEventSize: ec.MaxEventSize, ContextKeySelectors: ec.ContextKeySelectors }, `${at}eventConfiguration.`));
      } else if (s.op === 'PutInsightSelectors') {
        const is = await c.ct.send(new ct.GetInsightSelectorsCommand({ EventDataStore: arn }));
        out.push(...cmp(rest, { InsightSelectors: is.InsightSelectors, InsightsDestination: is.InsightsDestination }, `${at}insights.`));
      } else if (s.op === 'EnableFederation') {
        if (g.FederationStatus !== 'ENABLED' && g.FederationStatus !== 'ENABLING') out.push(`${at}FederationStatus: ${JSON.stringify(g.FederationStatus)}`);
      }
    }
  } else if (r.kind === 'channel' && arn) {
    const g = await c.ct.send(new ct.GetChannelCommand({ Channel: arn }));
    const { Tags: _t, ...rest } = first;
    out.push(...cmp(rest, g));
  } else if (r.kind === 'resourcepolicy') {
    const g = await c.ct.send(new ct.GetResourcePolicyCommand({ ResourceArn: first.ResourceArn }));
    const parse = (x: unknown) => { try { return JSON.parse(String(x)); } catch { return x; } };
    out.push(...cmp(parse(first.ResourcePolicy), parse(g.ResourcePolicy), `${at}ResourcePolicy.`));
  } else if (r.kind === 'dashboard' && arn) {
    const g = await c.ct.send(new ct.GetDashboardCommand({ DashboardId: arn }));
    const { TagsList: _t, Name: _n, ...rest } = first;
    out.push(...cmp(rest, g));
  }
  return out;
}

async function callSupport(c: Clients, conn: EmulatorConnection, step: Step, id: string, values: TokenValues, cleanup: (() => Promise<unknown>)[]): Promise<void> {
  const i = step.input as any;
  switch (step.op) {
    case 'CreateBucket':
      await c.s3.send(new s3.CreateBucketCommand(i));
      cleanup.push(() => c.s3.send(new s3.DeleteBucketCommand({ Bucket: i.Bucket })));
      return;
    case 'PutBucketPolicy':
      await c.s3.send(new s3.PutBucketPolicyCommand(i));
      cleanup.push(() => c.s3.send(new s3.DeleteBucketPolicyCommand({ Bucket: i.Bucket })));
      return;
    case 'CreateLogGroup':
      await c.logs.send(new cwl.CreateLogGroupCommand(i));
      cleanup.push(() => c.logs.send(new cwl.DeleteLogGroupCommand({ logGroupName: i.logGroupName })));
      return;
    case 'PutRetentionPolicy':
      await c.logs.send(new cwl.PutRetentionPolicyCommand(i));
      return;
    case 'CreateRole':
      await c.iam.send(new iam.CreateRoleCommand(i));
      cleanup.push(() => c.iam.send(new iam.DeleteRoleCommand({ RoleName: i.RoleName })));
      return;
    case 'PutRolePolicy':
      await c.iam.send(new iam.PutRolePolicyCommand(i));
      cleanup.push(() => c.iam.send(new iam.DeleteRolePolicyCommand({ RoleName: i.RoleName, PolicyName: i.PolicyName })));
      return;
    case 'AttachRolePolicy':
      await c.iam.send(new iam.AttachRolePolicyCommand(i));
      cleanup.push(() => c.iam.send(new iam.DetachRolePolicyCommand(i)));
      return;
    case 'CreateKey': {
      let cache = keyCache.get(conn);
      if (!cache) { cache = new Map(); keyCache.set(conn, cache); }
      const k = JSON.stringify(i);
      let key = cache.get(k);
      if (!key) {
        const r = await c.kms.send(new CreateKeyCommand(i));
        key = { id: String(r.KeyMetadata?.KeyId), arn: String(r.KeyMetadata?.Arn) };
        cache.set(k, key);
      }
      values.keyid[id] = key.id;
      values.arn[id] = key.arn;
      return;
    }
    case 'CreateTopic': {
      const r = await c.sns.send(new sns.CreateTopicCommand(i));
      cleanup.push(() => c.sns.send(new sns.DeleteTopicCommand({ TopicArn: r.TopicArn })));
      return;
    }
    case 'SetTopicAttributes':
      await c.sns.send(new sns.SetTopicAttributesCommand(i));
      return;
    case 'Subscribe': {
      const r = await c.sns.send(new sns.SubscribeCommand(i));
      if (r.SubscriptionArn) cleanup.push(() => c.sns.send(new sns.UnsubscribeCommand({ SubscriptionArn: r.SubscriptionArn })));
      return;
    }
    case 'CreateQueue': {
      const r = await c.sqs.send(new sqs.CreateQueueCommand(i));
      values.arn[id] = String(r.QueueUrl);
      cleanup.push(() => c.sqs.send(new sqs.DeleteQueueCommand({ QueueUrl: r.QueueUrl })));
      return;
    }
    case 'SetQueueAttributes':
      await c.sqs.send(new sqs.SetQueueAttributesCommand(i));
      return;
    default:
      throw new MapperError(`no client for ${step.op}`);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: CloudTrailApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  try {
    await wipe(c);
  } catch (e) {
    return fail('wipe', e);
  }
  const values: TokenValues = { name: {}, arn: {}, keyid: {} };
  for (const r of input.calls) {
    if (isCloudTrail(r.kind)) values.name[r.logicalId] = `cdkpf-${r.logicalId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 20)}-${hex(4)}`;
    else if (r.kind === 'bucket') values.name[r.logicalId] = `cdkpf-ct-${hex(8)}`;
    else values.name[r.logicalId] = `cdkpf-ct-${r.logicalId.slice(0, 20)}-${hex(4)}`;
  }
  const cleanup: (() => Promise<unknown>)[] = [];
  const created: { r: ResourceCall; sent: Step[]; arn?: string }[] = [];
  try {
    for (const r of input.calls) {
      let steps: Step[];
      try {
        // 自分の ARN（作成の応答で決まる）は作成後の設定呼び出しのために残す
        steps = replaceTokens(r.steps, isCloudTrail(r.kind) ? { ...values, arn: { ...values.arn, [r.logicalId]: arnToken(r.logicalId) } } : values);
      } catch (e) {
        return fail(`tokens ${r.logicalId}`, e);
      }
      if (r.rerandomizeName) steps[0] = { ...steps[0], input: { ...steps[0].input, Name: rerandomize(String(steps[0].input.Name)) } };
      if (!isCloudTrail(r.kind)) {
        for (const s of steps) {
          try {
            await callSupport(c, conn, s, r.logicalId, values, cleanup);
          } catch (e) {
            return fail(`${s.op} ${r.logicalId}`, e);
          }
        }
        continue;
      }
      let arn: string | undefined;
      for (const [i, s0] of steps.entries()) {
        let s = s0;
        if (i > 0 && arn !== undefined) {
          try {
            s = { ...s0, input: replaceTokens(s0.input, { ...values, arn: { ...values.arn, [r.logicalId]: arn } }) };
          } catch (e) {
            return fail(`tokens ${r.logicalId}`, e);
          }
          steps[i] = s;
        }
        let res: any;
        try {
          res = await c.ct.send(new CT_COMMANDS[s.op](s.input));
        } catch (e) {
          return reject(e, `${s.op} ${r.logicalId}`);
        }
        if (i === 0) {
          if (r.kind === 'trail') {
            const n = String(s.input.Name);
            cleanup.push(() => c.ct.send(new ct.DeleteTrailCommand({ Name: n })));
          } else if (r.kind === 'eds') {
            arn = String(res.EventDataStoreArn);
            const a = arn;
            cleanup.push(() => deleteEds(c, a));
          } else if (r.kind === 'channel') {
            arn = String(res.ChannelArn);
            const a = arn;
            cleanup.push(() => c.ct.send(new ct.DeleteChannelCommand({ Channel: a })));
          } else if (r.kind === 'dashboard') {
            arn = String(res.DashboardArn);
            const a = arn;
            cleanup.push(() => deleteDashboard(c, a));
          } else if (r.kind === 'resourcepolicy') {
            const a = String(s.input.ResourceArn);
            cleanup.push(() => c.ct.send(new ct.DeleteResourcePolicyCommand({ ResourceArn: a })));
          }
          if (arn !== undefined) values.arn[r.logicalId] = arn;
        }
      }
      created.push({ r, sent: steps, arn });
    }
    const mismatches: string[] = [];
    for (const { r, sent, arn } of created) {
      try {
        mismatches.push(...await readBack(c, r, sent, arn));
      } catch (e) {
        return fail(`get ${r.logicalId}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) {
      await f().catch(() => undefined);
    }
    await sleep(0);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする CloudTrail リソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => isCloudTrail(KIND_OF[rs[x]?.Type]));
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

/** 名前の境界（3-128 文字、英数字と . _ - 、隣り合う記号、IP アドレスの形、先頭末尾の記号）。 */
const NAMES_COMMON = ['abc', 'ab', 'a', 'a'.repeat(128), 'a'.repeat(129), 'a.b-c_d', 'a..b', 'a--b', 'a__b', 'a.-b', '-abc', 'abc-', '_abc', '.abc',
  'a b', 'a/b', 'a:b', 'ABC', '1.2.3.4', '192.168.10.10', '1.2.3', '1.2.3.4.5', 'é', ''];
export const NAMES: Readonly<Record<string, string[]>> = {
  TrailName: [...NAMES_COMMON, `arn:aws:cloudtrail:${REGION}:${EMULATOR_ACCOUNT}:trail/abc`],
  Name: NAMES_COMMON,
  PolicyName: [],
};

/** 列挙の兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  ReadWriteType: ['All', 'ReadOnly', 'WriteOnly', 'all', 'None', ''],
  InsightType: ['ApiCallRateInsight', 'ApiErrorRateInsight', 'apicallrateinsight', 'X', ''],
  MaxEventSize: ['Standard', 'Large', 'large', 'Huge', ''],
  BillingMode: ['EXTENDABLE_RETENTION_PRICING', 'FIXED_RETENTION_PRICING', 'fixed_retention_pricing', ''],
  InsightsDestination: [''],
  Source: ['Custom', 'custom', 'Partner', ''],
  Unit: ['HOURS', 'DAYS', 'hours', 'MINUTES', ''],
  Status: ['ENABLED', 'DISABLED', 'enabled', ''],
  EventCategory: ['Data', 'Management', 'data', ''],
};
const DATA_RESOURCE_TYPES = ['AWS::S3::Object', 'AWS::Lambda::Function', 'AWS::DynamoDB::Table', 'AWS::SQS::Queue', 'AWS::S3::Bucket', 'AWS::S3Outposts::Object', 's3::object', ''];
/** フィールドの名前と、そのフィールドの値の代表。 */
const FIELD_NAMES = ['eventCategory', 'resources.type', 'resources.ARN', 'readOnly', 'eventSource', 'eventName', 'eventType', 'errorCode',
  'sessionCredentialFromConsole', 'userIdentity.arn', 'vpcEndpointId', 'eventTypeName', 'EventCategory', 'cdkpfNoSuchField', ''];
const FIELD_VALUES: Record<string, string[]> = {
  eventCategory: ['Management', 'Data', 'NetworkActivity', 'Insight', 'ConfigurationItem', 'ActivityAuditLog', 'management', 'X', ''],
  'resources.type': ['AWS::S3::Object', 'AWS::Lambda::Function', 'AWS::DynamoDB::Table', 'AWS::S3::AccessPoint', 'AWS::SQS::Queue', 'AWS::EC2::VPCEndpoint', 'X', ''],
  readOnly: ['true', 'false', 'TRUE', 'yes', ''],
  errorCode: ['VpceAccessDenied', 'AccessDenied', 'X', ''],
  eventSource: ['s3.amazonaws.com', 'kms.amazonaws.com', 'ec2.amazonaws.com', 'X', ''],
  'resources.ARN': ['arn:aws:s3:::b/', 'arn:aws:s3:::b', 'arn:aws:s3', 'X', ''],
  sessionCredentialFromConsole: ['true', 'false', 'X'],
};
/** 数値の項目ごとの境界。 */
const BOUNDS: Record<string, number[]> = {
  RetentionPeriod: [6, 7, 8, 90, 365, 366, 2557, 2558, 3653, 3654],
  Value: [0, 1, 6, 12, 24, 25, 7, 8],
  RetentionInDays: [],
};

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
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    const inSelector = at.includes('FieldSelectors');
    if (inSelector && key === 'Field') {
      for (const f of FIELD_NAMES) if (f !== v) yield ['field', setAt(base, at, f)];
      continue;
    }
    if (inSelector && (OPERATORS as readonly string[]).includes(key)) {
      const field = getAt(base, [...at.slice(0, at.indexOf(key)), 'Field']);
      for (const e of FIELD_VALUES[String(field)] ?? []) if (e !== v) yield ['field-value', setAt(base, at, e)];
      if (typeof v === 'string') yield ['field-value', setAt(base, at, `${v}x`)];
      continue;
    }
    if (key === 'Type' && at.includes('DataResources')) {
      for (const e of DATA_RESOURCE_TYPES) if (e !== v) yield ['data-type', setAt(base, at, e)];
      continue;
    }
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const names = NAMES[key];
    if (names) for (const e of names) if (e !== v) yield ['name', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && !names) yield ['empty-string', setAt(base, at, '')];
  }
}

/** 演算子の付け替え（Equals -> StartsWith など）と、セレクタ内のフィールドの足し引き。 */
function* gSelectors(base: P): Gen {
  const ses = Array.isArray(base.AdvancedEventSelectors) ? base.AdvancedEventSelectors : [];
  for (const [i, s] of ses.entries()) {
    const fss = Array.isArray(s?.FieldSelectors) ? s.FieldSelectors : [];
    for (const [j, f] of fss.entries()) {
      if (!isObj(f)) continue;
      for (const op of OPERATORS) {
        const cur = OPERATORS.find((o) => f[o] !== undefined);
        if (cur === undefined || cur === op) continue;
        const nf: Record<string, unknown> = { ...clone(f) };
        nf[op] = nf[cur];
        delete nf[cur];
        yield ['operator', setAt(base, ['AdvancedEventSelectors', i, 'FieldSelectors', j], nf)];
      }
      for (const op of ['Equals', 'NotEquals', 'StartsWith']) {
        if (f[op] === undefined) yield ['operator-added', setAt(base, ['AdvancedEventSelectors', i, 'FieldSelectors', j, op], ['x'])];
      }
      yield ['operator-empty', setAt(base, ['AdvancedEventSelectors', i, 'FieldSelectors', j], { Field: f.Field })];
      if (Array.isArray(f.Equals)) yield ['empty-list', setAt(base, ['AdvancedEventSelectors', i, 'FieldSelectors', j, 'Equals'], [])];
    }
    const has = (field: string) => fss.some((f: any) => f?.Field === field);
    const add = (fs: Record<string, unknown>) => setAt(base, ['AdvancedEventSelectors', i, 'FieldSelectors'], [...clone(fss), fs]);
    for (const extra of [
      { Field: 'readOnly', Equals: ['true'] }, { Field: 'eventName', Equals: ['PutObject'] }, { Field: 'eventSource', Equals: ['s3.amazonaws.com'] },
      { Field: 'resources.type', Equals: ['AWS::S3::Object'] }, { Field: 'resources.ARN', StartsWith: ['arn:aws:s3:::b/'] },
      { Field: 'errorCode', Equals: ['VpceAccessDenied'] }, { Field: 'eventCategory', Equals: ['Data'] }, { Field: 'eventType', Equals: ['AwsApiCall'] },
      { Field: 'userIdentity.arn', NotStartsWith: ['arn:aws:iam::000000000000:role/x'] }, { Field: 'sessionCredentialFromConsole', Equals: ['true'] },
    ]) yield [has(extra.Field) ? 'field-duplicate' : 'field-added', add(extra)];
    yield ['name', setAt(base, ['AdvancedEventSelectors', i, 'Name'], 'a'.repeat(1001))];
    yield ['name', setAt(base, ['AdvancedEventSelectors', i, 'Name'], '')];
  }
}

const S3_ADV = [{ Field: 'eventCategory', Equals: ['Data'] }, { Field: 'resources.type', Equals: ['AWS::S3::Object'] }];
const MGMT_ADV = [{ Field: 'eventCategory', Equals: ['Management'] }];
const ADDS: Readonly<Partial<Record<Kind, [Path, unknown[]][]>>> = {
  trail: [
    [['EventSelectors'], [
      [{ ReadWriteType: 'All', IncludeManagementEvents: true }],
      [{ ReadWriteType: 'All', IncludeManagementEvents: false }],
      [{ IncludeManagementEvents: true, DataResources: [{ Type: 'AWS::S3::Object', Values: ['arn:aws:s3'] }] }],
      [{ IncludeManagementEvents: true, DataResources: [{ Type: 'AWS::S3::Object', Values: ['arn:aws:s3:::b/'] }] }],
      [{ IncludeManagementEvents: true, DataResources: [{ Type: 'AWS::S3::Object', Values: ['arn:aws:s3:::b'] }] }],
      [{ IncludeManagementEvents: true, DataResources: [{ Type: 'AWS::Lambda::Function', Values: ['arn:aws:lambda'] }] }],
      [{ IncludeManagementEvents: true, DataResources: [{ Type: 'AWS::DynamoDB::Table', Values: ['arn:aws:dynamodb'] }] }],
      [{ IncludeManagementEvents: true, DataResources: [{ Type: 'AWS::SQS::Queue', Values: ['arn:aws:sqs'] }] }],
      [{ IncludeManagementEvents: true, ExcludeManagementEventSources: ['kms.amazonaws.com'] }],
      [{ IncludeManagementEvents: true, ExcludeManagementEventSources: ['s3.amazonaws.com'] }],
      [{ IncludeManagementEvents: false, ExcludeManagementEventSources: ['kms.amazonaws.com'] }],
      [{ ReadWriteType: 'All' }, { ReadWriteType: 'All' }],
      Array.from({ length: 6 }, () => ({ ReadWriteType: 'All' })),
      [],
    ]],
    [['AdvancedEventSelectors'], [
      [{ FieldSelectors: MGMT_ADV }],
      [{ FieldSelectors: S3_ADV }],
      [{ FieldSelectors: [S3_ADV[0]] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['NetworkActivity'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['NetworkActivity'] }, { Field: 'eventSource', Equals: ['s3.amazonaws.com'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['NetworkActivity'] }, { Field: 'eventSource', Equals: ['s3.amazonaws.com'] }, { Field: 'errorCode', Equals: ['VpceAccessDenied'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['Management'] }, { Field: 'eventSource', NotEquals: ['kms.amazonaws.com'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['Management'] }, { Field: 'readOnly', Equals: ['true'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['Management'] }, { Field: 'resources.type', Equals: ['AWS::S3::Object'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['Management'] }, { Field: 'eventName', Equals: ['x'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', StartsWith: ['Data'] }, S3_ADV[1]] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['Data'] }, { Field: 'resources.type', Equals: ['AWS::S3::Object', 'AWS::Lambda::Function'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['Data', 'Management'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['Insight'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['ConfigurationItem'] }] }],
      [{ FieldSelectors: MGMT_ADV }, { FieldSelectors: MGMT_ADV }],
      [{ FieldSelectors: S3_ADV, Name: 'n' }, { FieldSelectors: S3_ADV, Name: 'n' }],
      [{ FieldSelectors: [...S3_ADV, { Field: 'resources.ARN', StartsWith: Array.from({ length: 499 }, (_, i) => `arn:aws:s3:::b${i}/`) }] }],
      [{ FieldSelectors: [...S3_ADV, { Field: 'resources.ARN', StartsWith: Array.from({ length: 498 }, (_, i) => `arn:aws:s3:::b${i}/`) }] }],
      [],
    ]],
    [['InsightSelectors'], [
      [{ InsightType: 'ApiCallRateInsight' }], [{ InsightType: 'ApiErrorRateInsight' }], [{ InsightType: 'X' }],
      [{ InsightType: 'ApiCallRateInsight' }, { InsightType: 'ApiCallRateInsight' }], [],
      [{ InsightType: 'ApiCallRateInsight', EventCategories: ['Management'] }], [{ InsightType: 'ApiCallRateInsight', EventCategories: ['Data'] }],
      [{ InsightType: 'ApiCallRateInsight', EventCategories: ['X'] }],
    ]],
    [['AggregationConfigurations'], [
      [{ EventCategory: 'Data', Templates: ['API_ACTIVITY'] }], [{ EventCategory: 'Data', Templates: ['X'] }], [{ EventCategory: 'Management', Templates: ['API_ACTIVITY'] }],
      [{ EventCategory: 'Data', Templates: [] }],
    ]],
    [['TrailName'], NAMES.TrailName],
    [['S3KeyPrefix'], ['p', 'a/b', '/p', 'p/', 'a'.repeat(200), 'a'.repeat(201), '']],
    [['IsMultiRegionTrail'], [true, false]],
    [['IncludeGlobalServiceEvents'], [true, false]],
    [['IsOrganizationTrail'], [true]],
    [['EnableLogFileValidation'], [true, false]],
    [['KMSKeyId'], [
      `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`, 'alias/aws/cloudtrail', 'alias/nope',
      '11111111-2222-3333-4444-555555555555', `arn:aws:kms:us-west-2:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`, 'x', '',
    ]],
    [['SnsTopicName'], ['cdkpf-no-such-topic', `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:cdkpf-no-such-topic`, '']],
    [['CloudWatchLogsLogGroupArn'], [`arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:cdkpf-no-such:*`]],
    [['CloudWatchLogsRoleArn'], [`arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-no-such`]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }], [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }], [{ Key: '', Value: 'v' }]]],
  ],
  eds: [
    [['RetentionPeriod'], [6, 7, 8, 2557, 2558, 3653, 3654, 0]],
    [['BillingMode'], ['FIXED_RETENTION_PRICING', 'EXTENDABLE_RETENTION_PRICING', 'X']],
    [['MaxEventSize'], ['Standard', 'Large', 'X']],
    [['ContextKeySelectors'], [
      [{ Type: 'RequestContext', Equals: ['eventName'] }], [{ Type: 'TagContext', Equals: ['k'] }], [{ Type: 'X', Equals: ['k'] }],
      [{ Type: 'RequestContext', Equals: ['k'] }, { Type: 'RequestContext', Equals: ['k'] }],
      [{ Type: 'RequestContext', Equals: ['k'] }, { Type: 'TagContext', Equals: ['k'] }, { Type: 'TagContext', Equals: ['j'] }], [],
    ]],
    [['InsightSelectors'], [[{ InsightType: 'ApiCallRateInsight' }], [{ InsightType: 'X' }]]],
    [['InsightsDestination'], [`arn:aws:cloudtrail:${REGION}:${EMULATOR_ACCOUNT}:eventdatastore/11111111-2222-3333-4444-555555555555`, 'x']],
    [['KmsKeyId'], ['alias/nope', `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`]],
    [['IngestionEnabled'], [true, false]],
    [['FederationEnabled'], [true]],
    [['FederationRoleArn'], [`arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-no-such`]],
    [['OrganizationEnabled'], [true]],
    [['Name'], NAMES.Name],
    [['AdvancedEventSelectors'], [
      [{ FieldSelectors: MGMT_ADV }], [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['ConfigurationItem'] }] }],
      [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['ActivityAuditLog'] }] }], [{ FieldSelectors: [{ Field: 'eventCategory', Equals: ['Management', 'ConfigurationItem'] }] }],
      [{ FieldSelectors: S3_ADV }], [],
    ]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }]]],
  ],
  channel: [
    [['Name'], NAMES.Name],
    [['Source'], ['Custom', 'custom', '']],
    [['Destinations'], [[], [{ Type: 'EVENT_DATA_STORE', Location: 'x' }], [{ Type: 'AWS_SERVICE', Location: 'x' }]]],
  ],
  dashboard: [
    [['Name'], NAMES.Name],
    [['RefreshSchedule'], [{ Frequency: { Unit: 'HOURS', Value: 1 }, Status: 'ENABLED' }, { Frequency: { Unit: 'DAYS', Value: 1 }, Status: 'ENABLED', TimeOfDay: '00:00' },
      { Frequency: { Unit: 'HOURS', Value: 7 }, Status: 'ENABLED' }, { Status: 'ENABLED' }, { Frequency: { Unit: 'HOURS', Value: 1 }, TimeOfDay: '25:00' }]],
    [['TerminationProtectionEnabled'], [true, false]],
    [['Widgets'], [[{ QueryStatement: 'SELECT 1', ViewProperties: { View: 'Table' } }], []]],
  ],
};

function* gAdds(kind: Kind, base: P): Gen {
  for (const [at, vals] of ADDS[kind] ?? []) {
    if (getAt(base, at) !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, at, v)];
  }
  // 両方のセレクタ（PutEventSelectors はどちらか一方）
  if (kind === 'trail' && base.EventSelectors !== undefined && base.AdvancedEventSelectors === undefined) yield ['add', setAt(base, ['AdvancedEventSelectors'], [{ FieldSelectors: MGMT_ADV }])];
  if (kind === 'trail' && base.AdvancedEventSelectors !== undefined && base.EventSelectors === undefined) yield ['add', setAt(base, ['EventSelectors'], [{ ReadWriteType: 'All' }])];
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

export const cloudtrail: ApiFamily = {
  name: 'cloudtrail',
  resourceTypes: [...Object.keys(KIND_OF), PROBE, LAMBDA],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-cloudtrail-')).sort(),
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
      if (!ft || ft.Type !== pass.Resources[id].Type) continue;
      for (const [kind, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gValues, gSelectors, gAdds.bind(null, kind), gOmission, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      if (pass.Resources[id].DependsOn !== undefined) {
        const t = clone(pass);
        delete t.Resources[id].DependsOn;
        yield ['depends-on-removed', t];
      }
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
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => isCloudTrail(KIND_OF[rs[x]?.Type])).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
