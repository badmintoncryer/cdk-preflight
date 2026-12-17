/**
 * emulator-sweep の AWS Config ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを参照の順に API で作る:
 *   AWS::Config::ConfigurationRecorder   -> PutConfigurationRecorder（Name を省けば生成名。RecordingGroup / RecordingMode は
 *                                           API の camelCase に。StartedOnCreate は false か省略だけ写す）
 *   AWS::Config::DeliveryChannel         -> PutDeliveryChannel（同上）
 *   AWS::Config::ConfigRule              -> PutConfigRule（名前は同じ PascalCase。オブジェクトの InputParameters は JSON 文字列に）
 *   AWS::Config::RemediationConfiguration -> PutRemediationConfigurations（1 件。FailedBatches が返れば拒否）
 *   AWS::Config::ConformancePack         -> PutConformancePack（TemplateBody だけ。CREATE_COMPLETE / CREATE_FAILED まで待つ。
 *                                           CREATE_FAILED は拒否）
 *   AWS::Config::ConfigurationAggregator -> PutConfigurationAggregator（Name を省けば生成名）
 * 読み戻し: DescribeConfigurationRecorders / DescribeDeliveryChannels / DescribeConfigRules / DescribeRemediationConfigurations /
 * DescribeConformancePacks / DescribeConfigurationAggregators。送った葉が同じ値で戻るかだけを見る（InputParameters は JSON として）。
 *
 * 前提リソース（テンプレートにあれば、エミュレータの中に作る。どれかが失敗したら inconclusive）:
 *   AWS::S3::Bucket（プロパティ無し、生成名）/ AWS::S3::BucketPolicy -> PutBucketPolicy、
 *   AWS::IAM::Role -> CreateRole + PutRolePolicy + AttachRolePolicy、AWS::SNS::Topic -> CreateTopic。
 * エミュレータの PutDeliveryChannel は記録係のロールを引き受けられるか、バケットポリシーで書けるかを確かめ、
 * PutConfigRule は記録係が無ければ NoAvailableConfigurationRecorderException を返す（1.0.1111 で実測。AWS と同じ）。
 * AWS::Config::OrganizationConfigRule は 1.0.1111 で NotImplemented（scaffolded）なので MapperError。
 *
 * 記録係と配信チャネルはリージョンに 1 つずつしか作れないので、呼び出しの前後で Config の状態を全部消す（wipe）。
 * 作る順: 参照（Ref / GetAtt / Sub）と DependsOn に従い、作れるものの中では前提リソース -> 記録係 -> 配信チャネル ->
 * ルール -> 修復 -> コンフォーマンスパック -> アグリゲータの順。擬似パラメータはエミュレータのアカウント（000000000000）と
 * us-east-1。未知のプロパティ・ほかのリソースタイプ・ほかの組み込み関数は MapperError（黙って捨てない）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as cfg from '@aws-sdk/client-config-service';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as iam from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as s3 from '@aws-sdk/client-s3';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as sns from '@aws-sdk/client-sns';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const NS = 'AWS::Config::';

export type Kind = 'recorder' | 'channel' | 'rule' | 'remediation' | 'pack' | 'aggregator'
| 'bucket' | 'bucketpolicy' | 'role' | 'topic';

export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}ConfigurationRecorder`]: 'recorder',
  [`${NS}DeliveryChannel`]: 'channel',
  [`${NS}ConfigRule`]: 'rule',
  [`${NS}RemediationConfiguration`]: 'remediation',
  [`${NS}ConformancePack`]: 'pack',
  [`${NS}ConfigurationAggregator`]: 'aggregator',
  'AWS::S3::Bucket': 'bucket',
  'AWS::S3::BucketPolicy': 'bucketpolicy',
  'AWS::IAM::Role': 'role',
  'AWS::SNS::Topic': 'topic',
};
/** 作る順（前提リソースは 0）。 */
const RANK: Readonly<Record<Kind, number>> = {
  bucket: 0, bucketpolicy: 0, role: 0, topic: 0, recorder: 1, channel: 2, rule: 3, remediation: 4, pack: 5, aggregator: 6,
};
export const isConfig = (k: Kind | undefined) => k !== undefined && RANK[k] > 0;

/** 呼び出し時に置き換える値（生成名・作ったリソースの ARN）。 */
export const nameToken = (id: string) => `\${cdkpf:name:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(name|arn):([^}]+)\}/g;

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
/** 書かれていれば写す（undefined は足さない）。 */
function put(out: Record<string, unknown>, key: string, v: unknown, f: (x: unknown) => unknown): void {
  if (v !== undefined) out[key] = f(v);
}

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** 名前のプロパティ（書かれていれば文字列のときだけ、省略なら生成名の印）。 */
const NAME_PROP: Partial<Record<Kind, string>> = {
  recorder: 'Name', channel: 'Name', rule: 'ConfigRuleName', pack: 'ConformancePackName', aggregator: 'ConfigurationAggregatorName',
};

function nameOf(resources: Record<string, any>, id: string, kind: Kind): string | undefined {
  const p = isObj(resources[id]?.Properties) ? resources[id].Properties : {};
  const key = NAME_PROP[kind];
  if (key === undefined || p[key] === undefined) return nameToken(id);
  return typeof p[key] === 'string' ? p[key] : undefined;
}

/** Ref（attr 無し）/ GetAtt の値。テンプレートに無い・写せない属性なら undefined。 */
function refValue(resources: Record<string, any>, id: string, attr: string | undefined): string | undefined {
  const kind = KIND_OF[resources[id]?.Type];
  switch (kind) {
    case 'bucket':
      return attr === undefined ? nameToken(id) : attr === 'Arn' ? `arn:aws:s3:::${nameToken(id)}` : undefined;
    case 'role':
      return attr === undefined ? nameToken(id) : attr === 'Arn' ? `arn:aws:iam::${EMULATOR_ACCOUNT}:role/${nameToken(id)}` : undefined;
    case 'topic':
      return attr === undefined || attr === 'TopicArn' ? `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:${nameToken(id)}` : attr === 'TopicName' ? nameToken(id) : undefined;
    case 'recorder':
    case 'channel':
    case 'pack':
      return attr === undefined ? nameOf(resources, id, kind) : undefined;
    case 'rule':
    case 'aggregator':
      return attr === undefined ? nameOf(resources, id, kind) : attr === 'Arn' || attr === 'ConfigurationAggregatorArn' ? arnToken(id) : undefined;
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

// ---------------------------------------------------------------- Config mappers

export interface Step { readonly op: string; readonly input: Record<string, unknown> }

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly steps: Step[];
  /** 先に作る論理 ID（参照と DependsOn）。 */
  readonly deps: string[];
}

function mapRecordingGroup(v: unknown, where: string): Record<string, unknown> {
  const g = obj(v, where);
  only(g, ['AllSupported', 'IncludeGlobalResourceTypes', 'ResourceTypes', 'ExclusionByResourceTypes', 'RecordingStrategy'], where);
  const out: Record<string, unknown> = {};
  put(out, 'allSupported', g.AllSupported, (x) => bool(x, `${where}.AllSupported`));
  put(out, 'includeGlobalResourceTypes', g.IncludeGlobalResourceTypes, (x) => bool(x, `${where}.IncludeGlobalResourceTypes`));
  put(out, 'resourceTypes', g.ResourceTypes, (x) => strs(x, `${where}.ResourceTypes`));
  put(out, 'exclusionByResourceTypes', g.ExclusionByResourceTypes, (x) => {
    const e = obj(x, `${where}.ExclusionByResourceTypes`);
    only(e, ['ResourceTypes'], `${where}.ExclusionByResourceTypes`);
    const o: Record<string, unknown> = {};
    put(o, 'resourceTypes', e.ResourceTypes, (y) => strs(y, `${where}.ExclusionByResourceTypes.ResourceTypes`));
    return o;
  });
  put(out, 'recordingStrategy', g.RecordingStrategy, (x) => {
    const s = obj(x, `${where}.RecordingStrategy`);
    only(s, ['UseOnly'], `${where}.RecordingStrategy`);
    const o: Record<string, unknown> = {};
    put(o, 'useOnly', s.UseOnly, (y) => str(y, `${where}.RecordingStrategy.UseOnly`));
    return o;
  });
  return out;
}

function mapRecordingMode(v: unknown, where: string): Record<string, unknown> {
  const m = obj(v, where);
  only(m, ['RecordingFrequency', 'RecordingModeOverrides'], where);
  const out: Record<string, unknown> = {};
  put(out, 'recordingFrequency', m.RecordingFrequency, (x) => str(x, `${where}.RecordingFrequency`));
  put(out, 'recordingModeOverrides', m.RecordingModeOverrides, (x) => list(x, `${where}.RecordingModeOverrides`).map((o0, i) => {
    const w = `${where}.RecordingModeOverrides[${i}]`;
    const o = obj(o0, w);
    only(o, ['Description', 'RecordingFrequency', 'ResourceTypes'], w);
    const r: Record<string, unknown> = {};
    put(r, 'description', o.Description, (y) => str(y, `${w}.Description`));
    put(r, 'resourceTypes', o.ResourceTypes, (y) => strs(y, `${w}.ResourceTypes`));
    put(r, 'recordingFrequency', o.RecordingFrequency, (y) => str(y, `${w}.RecordingFrequency`));
    return r;
  }));
  return out;
}

function mapRecorder(p: Record<string, any>, where: string, id: string): Step[] {
  only(p, ['Name', 'RoleARN', 'RecordingGroup', 'RecordingMode', 'StartedOnCreate'], where);
  if (p.StartedOnCreate !== undefined && bool(p.StartedOnCreate, `${where}.StartedOnCreate`)) {
    throw new MapperError(`${where}.StartedOnCreate: true (StartConfigurationRecorder) is not mapped`);
  }
  const r: Record<string, unknown> = { name: p.Name === undefined ? nameToken(id) : str(p.Name, `${where}.Name`) };
  put(r, 'roleARN', p.RoleARN, (x) => str(x, `${where}.RoleARN`));
  put(r, 'recordingGroup', p.RecordingGroup, (x) => mapRecordingGroup(x, `${where}.RecordingGroup`));
  put(r, 'recordingMode', p.RecordingMode, (x) => mapRecordingMode(x, `${where}.RecordingMode`));
  return [{ op: 'PutConfigurationRecorder', input: { ConfigurationRecorder: r } }];
}

function mapChannel(p: Record<string, any>, where: string, id: string): Step[] {
  only(p, ['Name', 'S3BucketName', 'S3KeyPrefix', 'S3KmsKeyArn', 'SnsTopicARN', 'ConfigSnapshotDeliveryProperties'], where);
  const d: Record<string, unknown> = { name: p.Name === undefined ? nameToken(id) : str(p.Name, `${where}.Name`) };
  put(d, 's3BucketName', p.S3BucketName, (x) => str(x, `${where}.S3BucketName`));
  put(d, 's3KeyPrefix', p.S3KeyPrefix, (x) => str(x, `${where}.S3KeyPrefix`));
  put(d, 's3KmsKeyArn', p.S3KmsKeyArn, (x) => str(x, `${where}.S3KmsKeyArn`));
  put(d, 'snsTopicARN', p.SnsTopicARN, (x) => str(x, `${where}.SnsTopicARN`));
  put(d, 'configSnapshotDeliveryProperties', p.ConfigSnapshotDeliveryProperties, (x) => {
    const w = `${where}.ConfigSnapshotDeliveryProperties`;
    const o = obj(x, w);
    only(o, ['DeliveryFrequency'], w);
    const r: Record<string, unknown> = {};
    put(r, 'deliveryFrequency', o.DeliveryFrequency, (y) => str(y, `${w}.DeliveryFrequency`));
    return r;
  });
  return [{ op: 'PutDeliveryChannel', input: { DeliveryChannel: d } }];
}

function mapSource(v: unknown, where: string): Record<string, unknown> {
  const s = obj(v, where);
  only(s, ['Owner', 'SourceIdentifier', 'SourceDetails', 'CustomPolicyDetails'], where);
  const out: Record<string, unknown> = {};
  put(out, 'Owner', s.Owner, (x) => str(x, `${where}.Owner`));
  put(out, 'SourceIdentifier', s.SourceIdentifier, (x) => str(x, `${where}.SourceIdentifier`));
  put(out, 'SourceDetails', s.SourceDetails, (x) => list(x, `${where}.SourceDetails`).map((d0, i) => {
    const w = `${where}.SourceDetails[${i}]`;
    const d = obj(d0, w);
    only(d, ['EventSource', 'MessageType', 'MaximumExecutionFrequency'], w);
    const r: Record<string, unknown> = {};
    for (const k of ['EventSource', 'MessageType', 'MaximumExecutionFrequency']) put(r, k, d[k], (y) => str(y, `${w}.${k}`));
    return r;
  }));
  put(out, 'CustomPolicyDetails', s.CustomPolicyDetails, (x) => {
    const w = `${where}.CustomPolicyDetails`;
    const d = obj(x, w);
    only(d, ['PolicyRuntime', 'PolicyText', 'EnableDebugLogDelivery'], w);
    const r: Record<string, unknown> = {};
    put(r, 'PolicyRuntime', d.PolicyRuntime, (y) => str(y, `${w}.PolicyRuntime`));
    put(r, 'PolicyText', d.PolicyText, (y) => str(y, `${w}.PolicyText`));
    put(r, 'EnableDebugLogDelivery', d.EnableDebugLogDelivery, (y) => bool(y, `${w}.EnableDebugLogDelivery`));
    return r;
  });
  return out;
}

function mapRule(p: Record<string, any>, where: string, id: string): Step[] {
  only(p, ['ConfigRuleName', 'Description', 'Scope', 'Source', 'InputParameters', 'MaximumExecutionFrequency', 'EvaluationModes'], where);
  const r: Record<string, unknown> = { ConfigRuleName: p.ConfigRuleName === undefined ? nameToken(id) : str(p.ConfigRuleName, `${where}.ConfigRuleName`) };
  put(r, 'Description', p.Description, (x) => str(x, `${where}.Description`));
  put(r, 'Scope', p.Scope, (x) => {
    const w = `${where}.Scope`;
    const s = obj(x, w);
    only(s, ['ComplianceResourceTypes', 'TagKey', 'TagValue', 'ComplianceResourceId'], w);
    const o: Record<string, unknown> = {};
    put(o, 'ComplianceResourceTypes', s.ComplianceResourceTypes, (y) => strs(y, `${w}.ComplianceResourceTypes`));
    for (const k of ['TagKey', 'TagValue', 'ComplianceResourceId']) put(o, k, s[k], (y) => str(y, `${w}.${k}`));
    return o;
  });
  put(r, 'Source', p.Source, (x) => mapSource(x, `${where}.Source`));
  // InputParameters は文字列でもオブジェクトでも書ける（スキーマ: ["string", "object"]）。API には JSON 文字列で送る
  put(r, 'InputParameters', p.InputParameters, (x) => (typeof x === 'string' ? x : JSON.stringify(obj(x, `${where}.InputParameters`))));
  put(r, 'MaximumExecutionFrequency', p.MaximumExecutionFrequency, (x) => str(x, `${where}.MaximumExecutionFrequency`));
  put(r, 'EvaluationModes', p.EvaluationModes, (x) => list(x, `${where}.EvaluationModes`).map((m0, i) => {
    const w = `${where}.EvaluationModes[${i}]`;
    const m = obj(m0, w);
    only(m, ['Mode'], w);
    const o: Record<string, unknown> = {};
    put(o, 'Mode', m.Mode, (y) => str(y, `${w}.Mode`));
    return o;
  }));
  return [{ op: 'PutConfigRule', input: { ConfigRule: r } }];
}

function mapRemediationParameters(v: unknown, where: string): Record<string, unknown> {
  const ps = obj(v, where);
  const out: Record<string, unknown> = {};
  for (const [name, x] of Object.entries(ps)) {
    const w = `${where}.${name}`;
    const o = obj(x, w);
    only(o, ['ResourceValue', 'StaticValue'], w);
    const r: Record<string, unknown> = {};
    put(r, 'ResourceValue', o.ResourceValue, (y) => {
      const rv = obj(y, `${w}.ResourceValue`);
      only(rv, ['Value'], `${w}.ResourceValue`);
      const q: Record<string, unknown> = {};
      put(q, 'Value', rv.Value, (z) => str(z, `${w}.ResourceValue.Value`));
      return q;
    });
    put(r, 'StaticValue', o.StaticValue, (y) => {
      const sv = obj(y, `${w}.StaticValue`);
      // CloudFormation のドキュメントは Values、スキーマのいくつかの版は Value と書く。どちらも API の Values に
      only(sv, ['Values'], `${w}.StaticValue`);
      const q: Record<string, unknown> = {};
      put(q, 'Values', sv.Values, (z) => strs(z, `${w}.StaticValue.Values`));
      return q;
    });
    out[name] = r;
  }
  return out;
}

function mapRemediation(p: Record<string, any>, where: string): Step[] {
  only(p, ['ConfigRuleName', 'TargetType', 'TargetId', 'TargetVersion', 'Parameters', 'ResourceType', 'Automatic', 'ExecutionControls',
    'MaximumAutomaticAttempts', 'RetryAttemptSeconds'], where);
  const r: Record<string, unknown> = {};
  for (const k of ['ConfigRuleName', 'TargetType', 'TargetId', 'TargetVersion', 'ResourceType']) put(r, k, p[k], (x) => str(x, `${where}.${k}`));
  put(r, 'Parameters', p.Parameters, (x) => mapRemediationParameters(x, `${where}.Parameters`));
  put(r, 'Automatic', p.Automatic, (x) => bool(x, `${where}.Automatic`));
  put(r, 'MaximumAutomaticAttempts', p.MaximumAutomaticAttempts, (x) => num(x, `${where}.MaximumAutomaticAttempts`));
  put(r, 'RetryAttemptSeconds', p.RetryAttemptSeconds, (x) => num(x, `${where}.RetryAttemptSeconds`));
  put(r, 'ExecutionControls', p.ExecutionControls, (x) => {
    const w = `${where}.ExecutionControls`;
    const e = obj(x, w);
    only(e, ['SsmControls'], w);
    const o: Record<string, unknown> = {};
    put(o, 'SsmControls', e.SsmControls, (y) => {
      const s = obj(y, `${w}.SsmControls`);
      only(s, ['ConcurrentExecutionRatePercentage', 'ErrorPercentage'], `${w}.SsmControls`);
      const q: Record<string, unknown> = {};
      for (const k of ['ConcurrentExecutionRatePercentage', 'ErrorPercentage']) put(q, k, s[k], (z) => num(z, `${w}.SsmControls.${k}`));
      return q;
    });
    return o;
  });
  return [{ op: 'PutRemediationConfigurations', input: { RemediationConfigurations: [r] } }];
}

function mapPack(p: Record<string, any>, where: string): Step[] {
  // TemplateS3Uri / TemplateSSMDocumentDetails はバケットのオブジェクトや SSM ドキュメントが要る。Tags / Source / Scope /
  // Type は 1.0.1111 時点の SDK の PutConformancePack に無い。どれも写さない
  only(p, ['ConformancePackName', 'TemplateBody', 'DeliveryS3Bucket', 'DeliveryS3KeyPrefix', 'ConformancePackInputParameters'], where);
  const r: Record<string, unknown> = {};
  put(r, 'ConformancePackName', p.ConformancePackName, (x) => str(x, `${where}.ConformancePackName`));
  put(r, 'TemplateBody', p.TemplateBody, (x) => str(x, `${where}.TemplateBody`));
  put(r, 'DeliveryS3Bucket', p.DeliveryS3Bucket, (x) => str(x, `${where}.DeliveryS3Bucket`));
  put(r, 'DeliveryS3KeyPrefix', p.DeliveryS3KeyPrefix, (x) => str(x, `${where}.DeliveryS3KeyPrefix`));
  put(r, 'ConformancePackInputParameters', p.ConformancePackInputParameters, (x) => list(x, `${where}.ConformancePackInputParameters`).map((e0, i) => {
    const w = `${where}.ConformancePackInputParameters[${i}]`;
    const e = obj(e0, w);
    only(e, ['ParameterName', 'ParameterValue'], w);
    return { ParameterName: str(e.ParameterName, `${w}.ParameterName`), ParameterValue: str(e.ParameterValue, `${w}.ParameterValue`) };
  }));
  return [{ op: 'PutConformancePack', input: r }];
}

function mapRegions(o: Record<string, any>, out: Record<string, unknown>, where: string): void {
  put(out, 'AwsRegions', o.AwsRegions, (x) => strs(x, `${where}.AwsRegions`));
  put(out, 'AllAwsRegions', o.AllAwsRegions, (x) => bool(x, `${where}.AllAwsRegions`));
}

function mapAggregator(p: Record<string, any>, where: string, id: string): Step[] {
  only(p, ['ConfigurationAggregatorName', 'AccountAggregationSources', 'OrganizationAggregationSource', 'Tags'], where);
  const r: Record<string, unknown> = {
    ConfigurationAggregatorName: p.ConfigurationAggregatorName === undefined ? nameToken(id) : str(p.ConfigurationAggregatorName, `${where}.ConfigurationAggregatorName`),
  };
  put(r, 'AccountAggregationSources', p.AccountAggregationSources, (x) => list(x, `${where}.AccountAggregationSources`).map((s0, i) => {
    const w = `${where}.AccountAggregationSources[${i}]`;
    const s = obj(s0, w);
    only(s, ['AccountIds', 'AwsRegions', 'AllAwsRegions'], w);
    const o: Record<string, unknown> = {};
    put(o, 'AccountIds', s.AccountIds, (y) => strs(y, `${w}.AccountIds`));
    mapRegions(s, o, w);
    return o;
  }));
  put(r, 'OrganizationAggregationSource', p.OrganizationAggregationSource, (x) => {
    const w = `${where}.OrganizationAggregationSource`;
    const s = obj(x, w);
    only(s, ['RoleArn', 'AwsRegions', 'AllAwsRegions'], w);
    const o: Record<string, unknown> = {};
    put(o, 'RoleArn', s.RoleArn, (y) => str(y, `${w}.RoleArn`));
    mapRegions(s, o, w);
    return o;
  });
  put(r, 'Tags', p.Tags, (x) => tagList(x, `${where}.Tags`));
  return [{ op: 'PutConfigurationAggregator', input: r }];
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
    case 'topic':
      only(p, [], where);
      return [{ op: 'CreateTopic', input: { Name: nameToken(id) } }];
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
    case 'recorder': steps = mapRecorder(p, where, logicalId); break;
    case 'channel': steps = mapChannel(p, where, logicalId); break;
    case 'rule': steps = mapRule(p, where, logicalId); break;
    case 'remediation': steps = mapRemediation(p, where); break;
    case 'pack': steps = mapPack(p, where); break;
    case 'aggregator': steps = mapAggregator(p, where, logicalId); break;
    default: steps = mapSupport(kind, p, where, logicalId);
  }
  const deps = [...refsIn(p0)].filter((d) => KIND_OF[resources[d]?.Type] !== undefined);
  return { logicalId, kind, steps, deps };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

export interface ConfigApiInput {
  /** 作る順。 */
  readonly calls: ResourceCall[];
  /**
   * テンプレートに記録係が無いのにルール・修復・パックがあるとき、先に作る最小の記録係（アカウントの状態）。
   * エミュレータは PutConfigRule の入力を検証する前に記録係の有無を見る（1.0.1111）が、AWS は入力の検証を先にする
   * （pf-config-rule-scope-* の fail テンプレートは記録係なしで入力の誤りを返した、us-east-1 2026-09-24）。
   */
  readonly standInRecorder: boolean;
}

export function toApiInput(template: any): ConfigApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const calls: ResourceCall[] = [];
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    const c = mapResource(String(r.Type), r.Properties, id, resources);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...c.deps, ...dependsOn.filter((d: unknown) => typeof d === 'string' && KIND_OF[resources[d]?.Type] !== undefined)])];
    calls.push({ ...c, deps });
  }
  if (!calls.some((c) => isConfig(c.kind))) throw new MapperError('no AWS::Config resource');
  const standInRecorder = !calls.some((c) => c.kind === 'recorder') && calls.some((c) => c.kind === 'rule' || c.kind === 'remediation' || c.kind === 'pack');
  return { calls: topoSort(calls), standInRecorder };
}

/** 依存の順。作れるものの中では RANK の小さいものから（前提リソース -> 記録係 -> 配信チャネル -> ルール -> ...）。 */
function topoSort(calls: ResourceCall[]): ResourceCall[] {
  const byId = new Map(calls.map((c) => [c.logicalId, c]));
  const out: ResourceCall[] = [];
  const done = new Set<string>();
  const pending = [...calls].sort((a, b) => RANK[a.kind] - RANK[b.kind] || a.logicalId.localeCompare(b.logicalId));
  while (pending.length) {
    const i = pending.findIndex((c) => c.deps.every((d) => done.has(d) || !byId.has(d)));
    if (i < 0) throw new MapperError(`circular references among ${pending.map((c) => c.logicalId).join(', ')}`);
    const [c] = pending.splice(i, 1);
    out.push(c);
    done.add(c.logicalId);
  }
  return out;
}

export interface TokenValues { name: Record<string, string>; arn: Record<string, string> }

export function replaceTokens<T>(v: T, values: TokenValues): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m, k: keyof TokenValues, id: string) => {
    const x = values[k][id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return JSON.stringify(x).slice(1, -1);
  });
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients {
  readonly cfg: cfg.ConfigServiceClient;
  readonly s3: s3.S3Client;
  readonly iam: iam.IAMClient;
  readonly sns: sns.SNSClient;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const cc = clientConfig(conn);
    c = {
      cfg: new cfg.ConfigServiceClient(cc),
      s3: new s3.S3Client({ ...cc, forcePathStyle: true }),
      iam: new iam.IAMClient(cc),
      sns: new sns.SNSClient(cc),
    };
    for (const x of Object.values(c)) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

const hex = (n: number) => randomBytes(n).toString('hex');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * エミュレータの Config を空にする（記録係と配信チャネルはリージョンに 1 つなので、前の呼び出しの取りこぼしが次を壊す）。
 * パックが作ったルールはパックを消すと消えるので、パックを先に消す。
 */
export async function wipe(c: cfg.ConfigServiceClient): Promise<void> {
  const packs = (await c.send(new cfg.DescribeConformancePacksCommand({}))).ConformancePackDetails ?? [];
  for (const p of packs) await c.send(new cfg.DeleteConformancePackCommand({ ConformancePackName: p.ConformancePackName })).catch(() => undefined);
  let token: string | undefined;
  do {
    const r = await c.send(new cfg.DescribeConfigRulesCommand({ NextToken: token }));
    for (const rule of r.ConfigRules ?? []) {
      await c.send(new cfg.DeleteRemediationConfigurationCommand({ ConfigRuleName: rule.ConfigRuleName })).catch(() => undefined);
      await c.send(new cfg.DeleteConfigRuleCommand({ ConfigRuleName: rule.ConfigRuleName })).catch(() => undefined);
    }
    token = r.NextToken;
  } while (token);
  const aggs = (await c.send(new cfg.DescribeConfigurationAggregatorsCommand({}))).ConfigurationAggregators ?? [];
  for (const a of aggs) await c.send(new cfg.DeleteConfigurationAggregatorCommand({ ConfigurationAggregatorName: a.ConfigurationAggregatorName })).catch(() => undefined);
  const chans = (await c.send(new cfg.DescribeDeliveryChannelsCommand({}))).DeliveryChannels ?? [];
  for (const d of chans) await c.send(new cfg.DeleteDeliveryChannelCommand({ DeliveryChannelName: d.name })).catch(() => undefined);
  const recs = (await c.send(new cfg.DescribeConfigurationRecordersCommand({}))).ConfigurationRecorders ?? [];
  for (const r of recs) {
    await c.send(new cfg.StopConfigurationRecorderCommand({ ConfigurationRecorderName: r.name })).catch(() => undefined);
    await c.send(new cfg.DeleteConfigurationRecorderCommand({ ConfigurationRecorderName: r.name })).catch(() => undefined);
  }
}

const CFG_COMMANDS: Record<string, new (input: any) => any> = {
  PutConfigurationRecorder: cfg.PutConfigurationRecorderCommand,
  PutDeliveryChannel: cfg.PutDeliveryChannelCommand,
  PutConfigRule: cfg.PutConfigRuleCommand,
  PutRemediationConfigurations: cfg.PutRemediationConfigurationsCommand,
  PutConformancePack: cfg.PutConformancePackCommand,
  PutConfigurationAggregator: cfg.PutConfigurationAggregatorCommand,
};

const parseJson = (x: unknown) => { try { return JSON.parse(String(x)); } catch { return x; } };

/** 往復比較用の形: PutConfigRule の ConfigRule（InputParameters は JSON として比べる）。 */
export function ruleView(r: Record<string, any>): Record<string, unknown> {
  const v = clone(r);
  if (typeof v.InputParameters === 'string') v.InputParameters = parseJson(v.InputParameters);
  return v;
}

async function readBack(c: cfg.ConfigServiceClient, r: ResourceCall, sent: Step): Promise<string[]> {
  const at = `${r.logicalId}.`;
  const cmp = (s: unknown, g: unknown) => subsetMismatches(canonicalJson(s), canonicalJson(g), at);
  const i = sent.input as Record<string, any>;
  switch (r.kind) {
    case 'recorder': {
      const name = String(i.ConfigurationRecorder.name);
      const g = await c.send(new cfg.DescribeConfigurationRecordersCommand({ ConfigurationRecorderNames: [name] }));
      return cmp(i.ConfigurationRecorder, g.ConfigurationRecorders?.[0] ?? {});
    }
    case 'channel': {
      const name = String(i.DeliveryChannel.name);
      const g = await c.send(new cfg.DescribeDeliveryChannelsCommand({ DeliveryChannelNames: [name] }));
      return cmp(i.DeliveryChannel, g.DeliveryChannels?.[0] ?? {});
    }
    case 'rule': {
      const name = String(i.ConfigRule.ConfigRuleName);
      const g = await c.send(new cfg.DescribeConfigRulesCommand({ ConfigRuleNames: [name] }));
      const got: any = clone(g.ConfigRules?.[0] ?? {});
      // DescribeConfigRules は PolicyText を返さない（空文字）。GetCustomRulePolicy で読む（AWS と同じ）
      if (got.Source?.CustomPolicyDetails !== undefined && !got.Source.CustomPolicyDetails.PolicyText) {
        got.Source.CustomPolicyDetails.PolicyText = (await c.send(new cfg.GetCustomRulePolicyCommand({ ConfigRuleName: name }))).PolicyText;
      }
      return cmp(ruleView(i.ConfigRule), ruleView(got));
    }
    case 'remediation': {
      const sentR = i.RemediationConfigurations[0];
      const g = await c.send(new cfg.DescribeRemediationConfigurationsCommand({ ConfigRuleNames: [String(sentR.ConfigRuleName)] }));
      return cmp(sentR, g.RemediationConfigurations?.[0] ?? {});
    }
    case 'pack': {
      const { TemplateBody: _t, ...rest } = i;
      const g = await c.send(new cfg.DescribeConformancePacksCommand({ ConformancePackNames: [String(i.ConformancePackName)] }));
      return cmp(rest, g.ConformancePackDetails?.[0] ?? {});
    }
    case 'aggregator': {
      const { Tags: _t, ...rest } = i;
      const g = await c.send(new cfg.DescribeConfigurationAggregatorsCommand({ ConfigurationAggregatorNames: [String(i.ConfigurationAggregatorName)] }));
      return cmp(rest, g.ConfigurationAggregators?.[0] ?? {});
    }
    default:
      return [];
  }
}

async function callSupport(c: Clients, step: Step, cleanup: (() => Promise<unknown>)[]): Promise<void> {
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
    case 'CreateTopic': {
      const r = await c.sns.send(new sns.CreateTopicCommand(i));
      cleanup.push(() => c.sns.send(new sns.DeleteTopicCommand({ TopicArn: r.TopicArn })));
      return;
    }
    default:
      throw new MapperError(`no client for ${step.op}`);
  }
}

const PACK_PENDING = new Set(['CREATE_IN_PROGRESS', 'UPDATE_IN_PROGRESS']);

/** パックの状態が落ち着くまで待つ。 */
async function settlePack(c: cfg.ConfigServiceClient, name: string): Promise<{ state: string; reason: string }> {
  let d: cfg.ConformancePackStatusDetail | undefined;
  for (let i = 0; i < 60; i++) {
    d = (await c.send(new cfg.DescribeConformancePackStatusCommand({ ConformancePackNames: [name] }))).ConformancePackStatusDetails?.[0];
    if (!PACK_PENDING.has(String(d?.ConformancePackState))) break;
    await sleep(i < 10 ? 100 : 500);
  }
  return { state: String(d?.ConformancePackState ?? ''), reason: String(d?.ConformancePackStatusReason ?? '') };
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: ConfigApiInput;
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
    if (!se) {
      // SDK のクライアント側検証（必須）はサービスへ届かない。API がそれを拒否するのと同じ扱い
      const name = String(e?.name ?? '');
      if (/ValidationError|ParamValidation/.test(name)) return { outcome: 'rejected', errorCode: name, errorMessage: String(e?.message ?? e) };
      return fail(stage, e);
    }
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  try {
    await wipe(c.cfg);
  } catch (e) {
    return fail('wipe', e);
  }
  const values: TokenValues = { name: {}, arn: {} };
  for (const r of input.calls) {
    values.name[r.logicalId] = r.kind === 'bucket' ? `cdkpf-cfg-${hex(8)}` : `cdkpf-${r.logicalId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 20)}-${hex(4)}`;
  }
  const cleanup: (() => Promise<unknown>)[] = [];
  const created: { r: ResourceCall; sent: Step }[] = [];
  try {
    if (input.standInRecorder) {
      try {
        await c.cfg.send(new cfg.PutConfigurationRecorderCommand({
          ConfigurationRecorder: { name: `cdkpf-standin-${hex(4)}`, roleARN: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-standin`, recordingGroup: { allSupported: true } },
        }));
      } catch (e) {
        return fail('stand-in recorder', e);
      }
    }
    for (const r of input.calls) {
      let steps: Step[];
      try {
        steps = replaceTokens(r.steps, values);
      } catch (e) {
        return fail(`tokens ${r.logicalId}`, e);
      }
      if (!isConfig(r.kind)) {
        for (const s of steps) {
          try {
            await callSupport(c, s, cleanup);
          } catch (e) {
            return fail(`${s.op} ${r.logicalId}`, e);
          }
        }
        continue;
      }
      const s = steps[0];
      let res: any;
      try {
        res = await c.cfg.send(new CFG_COMMANDS[s.op](s.input));
      } catch (e) {
        return reject(e, `${s.op} ${r.logicalId}`);
      }
      if (r.kind === 'remediation' && Array.isArray(res?.FailedBatches) && res.FailedBatches.length) {
        return { outcome: 'rejected', errorCode: 'FailedBatches', errorMessage: String(res.FailedBatches[0]?.FailureMessage ?? JSON.stringify(res.FailedBatches)) };
      }
      if (r.kind === 'rule' || r.kind === 'aggregator') {
        try {
          const name = String((s.input as any).ConfigRule?.ConfigRuleName ?? (s.input as any).ConfigurationAggregatorName);
          values.arn[r.logicalId] = r.kind === 'rule'
            ? String((await c.cfg.send(new cfg.DescribeConfigRulesCommand({ ConfigRuleNames: [name] }))).ConfigRules?.[0]?.ConfigRuleArn)
            : String(res?.ConfigurationAggregator?.ConfigurationAggregatorArn);
        } catch (e) {
          return fail(`arn ${r.logicalId}`, e);
        }
      }
      if (r.kind === 'pack') {
        let st: { state: string; reason: string };
        try {
          st = await settlePack(c.cfg, String((s.input as any).ConformancePackName));
        } catch (e) {
          return fail(`status ${r.logicalId}`, e);
        }
        if (st.state === 'CREATE_FAILED') return { outcome: 'rejected', errorCode: 'CREATE_FAILED', errorMessage: `${r.logicalId}: ConformancePack CREATE_FAILED. Reason: ${st.reason}` };
        if (st.state !== 'CREATE_COMPLETE') return { outcome: 'inconclusive', stage: `wait-pack ${r.logicalId}`, errorCode: st.state, errorMessage: st.reason };
      }
      created.push({ r, sent: s });
    }
    const mismatches: string[] = [];
    for (const { r, sent } of created) {
      try {
        mismatches.push(...await readBack(c.cfg, r, sent));
      } catch (e) {
        return fail(`get ${r.logicalId}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    await wipe(c.cfg).catch(() => undefined);
    for (const f of cleanup.reverse()) {
      await f().catch(() => undefined);
    }
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする Config リソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => isConfig(KIND_OF[rs[x]?.Type]));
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
  if (depth > 14 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 14) return [];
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

/** 名前の境界（長さ・文字種）。 */
const NAMES_COMMON = ['a', 'abc', 'a'.repeat(64), 'a'.repeat(65), 'a'.repeat(128), 'a'.repeat(129), 'a'.repeat(256), 'a'.repeat(257),
  'a-b_c', 'a.b', 'a b', 'a/b', 'a:b', '-abc', '1abc', 'ABC', 'é', ''];
export const NAMES: Readonly<Record<string, string[]>> = {
  ConfigRuleName: NAMES_COMMON,
  ConformancePackName: NAMES_COMMON,
  ConfigurationAggregatorName: NAMES_COMMON,
  Name: NAMES_COMMON,
};

const FREQUENCIES = ['One_Hour', 'Three_Hours', 'Six_Hours', 'Twelve_Hours', 'TwentyFour_Hours', 'one_hour', 'Two_Hours', ''];
const RESOURCE_TYPES = ['AWS::S3::Bucket', 'AWS::CloudTrail::Trail', 'AWS::IAM::User', 'AWS::IAM::Role', 'AWS::EC2::Instance', 'AWS::Config::ResourceCompliance',
  'AWS::Bogus::Type', 'aws::s3::bucket', ''];

/** 列挙の兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  Owner: ['AWS', 'CUSTOM_LAMBDA', 'CUSTOM_POLICY', 'aws', ''],
  MessageType: ['ConfigurationItemChangeNotification', 'OversizedConfigurationItemChangeNotification', 'ScheduledNotification',
    'ConfigurationSnapshotDeliveryCompleted', 'configurationitemchangenotification', ''],
  EventSource: ['aws.config', 'aws.s3', ''],
  MaximumExecutionFrequency: FREQUENCIES,
  DeliveryFrequency: FREQUENCIES,
  RecordingFrequency: ['CONTINUOUS', 'DAILY', 'continuous', 'WEEKLY', ''],
  UseOnly: ['ALL_SUPPORTED_RESOURCE_TYPES', 'INCLUSION_BY_RESOURCE_TYPES', 'EXCLUSION_BY_RESOURCE_TYPES', 'all_supported_resource_types', ''],
  TargetType: ['SSM_DOCUMENT', 'ssm_document', 'LAMBDA', ''],
  Value: ['RESOURCE_ID', 'RESOURCE_ARN', 'resource_id', ''],
  PolicyRuntime: ['guard-2.x.x', 'guard-1.x.x', 'guard-3.x.x', 'GUARD-2.X.X', ''],
  Mode: ['DETECTIVE', 'PROACTIVE', 'detective', ''],
  SourceIdentifier: ['S3_BUCKET_VERSIONING_ENABLED', 'IAM_PASSWORD_POLICY', 'REQUIRED_TAGS', 'CLOUDTRAIL_ENABLED', 'NO_SUCH_MANAGED_RULE',
    's3_bucket_versioning_enabled', ''],
  ResourceType: RESOURCE_TYPES,
};
/** 数値の境界（項目ごと）。 */
const BOUNDS: Record<string, number[]> = {
  MaximumAutomaticAttempts: [0, 1, 25, 26],
  RetryAttemptSeconds: [0, 1, 2678000, 2678001],
  ConcurrentExecutionRatePercentage: [0, 1, 100, 101],
  ErrorPercentage: [0, 1, 100, 101],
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
    const types = key === 'ResourceTypes' || key === 'ComplianceResourceTypes';
    if (types) {
      for (const e of RESOURCE_TYPES) if (e !== v) yield ['resource-type', setAt(base, at, e)];
      continue;
    }
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const names = at.length === 1 ? NAMES[key] : undefined;
    if (names) for (const e of names) if (e !== v) yield ['name', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && !names) yield ['empty-string', setAt(base, at, '')];
  }
}

const AWS_SOURCE = { Owner: 'AWS', SourceIdentifier: 'S3_BUCKET_VERSIONING_ENABLED' };
const POLICY_SOURCE = {
  Owner: 'CUSTOM_POLICY',
  CustomPolicyDetails: { PolicyRuntime: 'guard-2.x.x', PolicyText: 'rule cdkpf when resourceType == "AWS::S3::Bucket" { configuration exists }' },
  SourceDetails: [{ EventSource: 'aws.config', MessageType: 'ConfigurationItemChangeNotification' }],
};
const LAMBDA_SOURCE = {
  Owner: 'CUSTOM_LAMBDA',
  SourceIdentifier: `arn:aws:lambda:${REGION}:${EMULATOR_ACCOUNT}:function:cdkpf-none`,
  SourceDetails: [{ EventSource: 'aws.config', MessageType: 'ConfigurationItemChangeNotification' }],
};
const PACK_BODY = (rule: string) => `Resources:\n  R:\n    Type: AWS::Config::ConfigRule\n    Properties:\n      ConfigRuleName: cdkpf-pack-r\n      Source:\n        Owner: AWS\n        SourceIdentifier: ${rule}\n`;

/** トップレベル（や入れ子）に足す項目（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Partial<Record<Kind, [Path, unknown[]][]>>> = {
  rule: [
    [['Description'], ['d', 'a'.repeat(256), 'a'.repeat(257), '']],
    [['InputParameters'], [{}, { k: 'v' }, '{}', 'not json', '[]', { k: 1 }]],
    [['MaximumExecutionFrequency'], ['One_Hour', 'TwentyFour_Hours']],
    [['EvaluationModes'], [[{ Mode: 'DETECTIVE' }], [{ Mode: 'PROACTIVE' }], [{ Mode: 'DETECTIVE' }, { Mode: 'PROACTIVE' }], [{ Mode: 'DETECTIVE' }, { Mode: 'DETECTIVE' }], []]],
    [['Scope'], [{}, { ComplianceResourceTypes: ['AWS::S3::Bucket'] }, { ComplianceResourceTypes: [] }, { TagKey: 'k' }, { TagKey: 'k', TagValue: 'v' },
      { TagValue: 'v' }, { ComplianceResourceId: 'x' }, { ComplianceResourceId: 'x', ComplianceResourceTypes: ['AWS::S3::Bucket'] },
      { ComplianceResourceTypes: ['AWS::S3::Bucket'], TagKey: 'k' }, { TagKey: 'a'.repeat(128) }, { TagKey: 'a'.repeat(129) },
      { TagKey: 'k', TagValue: 'a'.repeat(256) }, { TagKey: 'k', TagValue: 'a'.repeat(257) },
      { ComplianceResourceTypes: Array.from({ length: 100 }, () => 'AWS::S3::Bucket') }, { ComplianceResourceTypes: Array.from({ length: 101 }, () => 'AWS::S3::Bucket') }]],
    [['Source'], [AWS_SOURCE, POLICY_SOURCE, LAMBDA_SOURCE]],
    [['Source', 'SourceDetails'], [[{ EventSource: 'aws.config', MessageType: 'ScheduledNotification', MaximumExecutionFrequency: 'One_Hour' }],
      [{ EventSource: 'aws.config', MessageType: 'ConfigurationItemChangeNotification' }], []]],
  ],
  recorder: [
    [['RecordingGroup'], [{ AllSupported: true }, { AllSupported: true, IncludeGlobalResourceTypes: true }, { AllSupported: false, ResourceTypes: ['AWS::IAM::User'] },
      { AllSupported: false, ResourceTypes: [] }, { AllSupported: false }, {}, { ResourceTypes: ['AWS::S3::Bucket'] },
      { RecordingStrategy: { UseOnly: 'EXCLUSION_BY_RESOURCE_TYPES' }, ExclusionByResourceTypes: { ResourceTypes: ['AWS::S3::Bucket'] }, AllSupported: false },
      { RecordingStrategy: { UseOnly: 'EXCLUSION_BY_RESOURCE_TYPES' }, ExclusionByResourceTypes: { ResourceTypes: [] }, AllSupported: false },
      { RecordingStrategy: { UseOnly: 'ALL_SUPPORTED_RESOURCE_TYPES' }, AllSupported: true },
      { RecordingStrategy: { UseOnly: 'INCLUSION_BY_RESOURCE_TYPES' }, AllSupported: false, ResourceTypes: ['AWS::S3::Bucket'] }]],
    [['RecordingMode'], [{ RecordingFrequency: 'CONTINUOUS' }, { RecordingFrequency: 'DAILY' }, {},
      { RecordingFrequency: 'CONTINUOUS', RecordingModeOverrides: [{ RecordingFrequency: 'DAILY', ResourceTypes: ['AWS::CloudTrail::Trail'] }] },
      { RecordingFrequency: 'CONTINUOUS', RecordingModeOverrides: [{ RecordingFrequency: 'DAILY', ResourceTypes: [] }] },
      { RecordingFrequency: 'CONTINUOUS', RecordingModeOverrides: [{ RecordingFrequency: 'CONTINUOUS', ResourceTypes: ['AWS::CloudTrail::Trail'] }] },
      { RecordingFrequency: 'DAILY', RecordingModeOverrides: [{ RecordingFrequency: 'DAILY', ResourceTypes: ['AWS::CloudTrail::Trail'] }] },
      { RecordingFrequency: 'CONTINUOUS', RecordingModeOverrides: [{ RecordingFrequency: 'DAILY', ResourceTypes: ['AWS::S3::Bucket'] }] },
      { RecordingFrequency: 'CONTINUOUS', RecordingModeOverrides: [{ RecordingFrequency: 'DAILY', ResourceTypes: ['AWS::CloudTrail::Trail'], Description: 'a'.repeat(256) }] },
      { RecordingFrequency: 'CONTINUOUS', RecordingModeOverrides: [{ RecordingFrequency: 'DAILY', ResourceTypes: ['AWS::CloudTrail::Trail'], Description: 'a'.repeat(257) }] }]],
    [['Name'], ['default', 'a'.repeat(256), 'a'.repeat(257)]],
  ],
  channel: [
    [['S3KeyPrefix'], ['p', 'AWSLogs', 'a/b', '/a', 'a/', 'a'.repeat(256), '']],
    [['ConfigSnapshotDeliveryProperties'], [{ DeliveryFrequency: 'One_Hour' }, { DeliveryFrequency: 'Two_Hours' }, {}]],
    [['S3KmsKeyArn'], ['not-an-arn', `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/00000000-0000-0000-0000-000000000000`]],
    [['SnsTopicARN'], ['not-an-arn', `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:cdkpf-none`]],
    [['Name'], ['default', 'a'.repeat(256), 'a'.repeat(257)]],
  ],
  remediation: [
    [['Automatic'], [true, false]],
    [['MaximumAutomaticAttempts'], [0, 1, 5, 25, 26]],
    [['RetryAttemptSeconds'], [0, 1, 60, 2678000, 2678001]],
    [['ExecutionControls'], [{ SsmControls: { ConcurrentExecutionRatePercentage: 10, ErrorPercentage: 10 } }, { SsmControls: {} }, {},
      { SsmControls: { ConcurrentExecutionRatePercentage: 0 } }, { SsmControls: { ErrorPercentage: 101 } }]],
    [['ResourceType'], ['AWS::S3::Bucket', 'AWS::Bogus::Type', '']],
    [['TargetVersion'], ['1', '$DEFAULT', '0', 'x']],
  ],
  pack: [
    [['DeliveryS3Bucket'], ['not-a-bucket', 'awsconfigconforms-cdkpf', 'a'.repeat(63), 'a'.repeat(64)]],
    [['DeliveryS3KeyPrefix'], ['p', 'a'.repeat(1024), 'a'.repeat(1025)]],
    [['ConformancePackInputParameters'], [[{ ParameterName: 'p', ParameterValue: 'v' }], [], Array.from({ length: 61 }, (_, i) => ({ ParameterName: `p${i}`, ParameterValue: 'v' }))]],
  ],
  aggregator: [
    [['OrganizationAggregationSource'], [{ RoleArn: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-none`, AllAwsRegions: true }]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }]]],
  ],
};

/** パックの TemplateBody を 1 か所ずつ変える。 */
function* gPackBody(base: P): Gen {
  if (typeof base.TemplateBody !== 'string') return;
  for (const r of ['S3_BUCKET_VERSIONING_ENABLED', 'NO_SUCH_MANAGED_RULE', 'IAM_PASSWORD_POLICY']) yield ['pack-body', setAt(base, ['TemplateBody'], PACK_BODY(r))];
  for (const b of ['', '{', 'Resources: {}', 'Resources:\n  Q:\n    Type: AWS::SQS::Queue\n', 'Parameters: {}\n', JSON.stringify({ Resources: {} })]) {
    yield ['pack-body', setAt(base, ['TemplateBody'], b)];
  }
  yield ['pack-body', setAt(base, ['TemplateBody'], `${PACK_BODY('S3_BUCKET_VERSIONING_ENABLED')}  R2:\n    Type: AWS::Config::RemediationConfiguration\n    Properties:\n      ConfigRuleName: cdkpf-pack-r\n      TargetType: SSM_DOCUMENT\n      TargetId: AWS-PublishSNSNotification\n`)];
}

/** アグリゲータの出どころの値: アカウント ID の形、リージョン名、空のリスト。 */
function* gAggregator(base: P): Gen {
  const srcs = Array.isArray(base.AccountAggregationSources) ? base.AccountAggregationSources : [];
  for (const [i, s] of srcs.entries()) {
    if (!isObj(s)) continue;
    for (const ids of [['12345678901'], ['1234567890123'], ['abcdefghijkl'], [], [EMULATOR_ACCOUNT, EMULATOR_ACCOUNT], Array.from({ length: 1001 }, (_, k) => String(100000000000 + k))]) {
      yield ['account-ids', setAt(base, ['AccountAggregationSources', i, 'AccountIds'], ids)];
    }
    for (const rs of [['us-east-1'], ['us-east-9'], ['US-EAST-1'], [], ['us-east-1', 'us-east-1']]) {
      const w = setAt(base, ['AccountAggregationSources', i, 'AwsRegions'], rs);
      delete w.AccountAggregationSources[i].AllAwsRegions;
      yield ['regions', w];
    }
    yield ['regions', setAt(base, ['AccountAggregationSources', i, 'AllAwsRegions'], false)];
  }
  if (srcs.length) yield ['duplication', setAt(base, ['AccountAggregationSources'], [...srcs, srcs[0]])];
}

function* gAdds(kind: Kind, base: P): Gen {
  for (const [at, vals] of ADDS[kind] ?? []) {
    const cur = getAt(base, at);
    for (const v of vals) if (JSON.stringify(cur) !== JSON.stringify(v)) yield ['add', setAt(base, at, v)];
  }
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

export const config: ApiFamily = {
  name: 'config',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-config-')).sort(),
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
      for (const g of [gValues, gAdds.bind(null, kind), gPackBody, gAggregator, gOmission, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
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
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => isConfig(KIND_OF[rs[x]?.Type])).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
