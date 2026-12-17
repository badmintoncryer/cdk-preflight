/**
 * emulator-sweep の CloudWatch Synthetics ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Synthetics リソースを API で作る:
 *   AWS::Synthetics::Canary -> CreateCanary、CREATING を抜けるまで GetCanary で待ち（ERROR は拒否）、
 *                              StartCanaryAfterCreation が true なら StartCanary（CloudFormation のハンドラと同じ順）
 *   AWS::Synthetics::Group  -> CreateGroup（Name / Tags）、ResourceArns は 1 本ずつ AssociateResource
 * キャナリー（論理 ID 順）-> グループの順に作り、GetCanary / GetGroup / ListGroupResources で往復を確かめ、
 * グループ・キャナリーの順に消す（動いているキャナリーは StopCanary してから DeleteCanary DeleteLambda）。
 *
 * マッパーは手書き。CloudFormation と API の名前の違い:
 *   SuccessRetentionPeriod / FailureRetentionPeriod -> SuccessRetentionPeriodInDays / FailureRetentionPeriodInDays
 *   VPCConfig -> VpcConfig（VpcId は API の入力に無く、ハンドラも送らないので落とす）
 *   Code.S3ObjectVersion -> Code.S3Version
 *   Code.Script -> Code.ZipFile（ハンドラと同じく 1 ファイルの zip。python は python/<file>.py、playwright は <file>.js、
 *                  ほかの nodejs は nodejs/node_modules/<file>.js。<file> は Handler の最後の "." より前）
 *   Replicas[] -> AddReplicaLocations[]（Location / VpcConfig / KmsKeyArn）
 *   Schedule.DurationInSeconds（スキーマ上は文字列）-> 数値
 *   Tags の Key/Value リスト -> マップ（同じキーが 2 度あると写せないので MapperError）
 * 作成時に送られないもの（DeleteLambdaResourcesOnCanaryDeletion は削除時、DryRunAndUpdate は更新時）は落とし、
 * 更新時にしか使われない VisualReference / VisualReferences、読み取り専用の Id / State / Code.SourceLocationArn、
 * レプリカの Tags / ResourcesToReplicateTags（送り先の API が分からない）は MapperError。知らない項目も MapperError。
 *
 * ランタイム: エミュレータ 1.0.1111 の DescribeRuntimeVersions は本物の AWS より古い一覧で（puppeteer は 11.0、
 * playwright は 3.0、selenium は 5.1 まで。廃止日も持たない）、本物の AWS が 2026-12-17 に一覧に載せている新しい版を
 * `Invalid runtime version specified` で拒否する（実測）。その版は同じ系統でエミュレータが知る最新の版に読み替えて送る
 * （RUNTIME_STAND_IN）。syn-nodejs-<n> と syn-java-<n> は系統ごと知らないので MapperError。一覧に無い文字列はそのまま送る。
 *
 * 前提リソース: エミュレータ 1.0.1111 の CreateCanary は実行ロール・成果物のバケット・コードのバケット・依存レイヤーを
 * 引かない（存在しない ARN や名前を受理する、実測）。テンプレートの AWS::IAM::Role / AWS::Lambda::LayerVersion /
 * AWS::S3::Bucket / AWS::KMS::Key / AWS::EC2::* は作らず、Ref / Fn::GetAtt の値の形だけ整えた代役にする。
 *
 * 名前: キャナリーとグループの名前はアカウントで一意なので、呼ぶたびに英字・数字を同じ種類の乱数に入れ替える
 * （長さ・記号・大小は保つので名前の形の検査はそのまま効く）。ResourceArns に出てくる元の名前も同じく読み替える。
 *
 * アカウント: テンプレートの自アカウント（${AWS::AccountId} と 123456789012）はエミュレータの 000000000000 に読み替える。
 * 直書きの 000000000000 は「よそのアカウント」として書かれているので、先に 999999999999 に読み替えて区別を保つ。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AssociateResourceCommand, CreateCanaryCommand, CreateGroupCommand, DeleteCanaryCommand, DeleteGroupCommand,
  GetCanaryCommand, GetGroupCommand, ListGroupResourcesCommand, StartCanaryCommand, StopCanaryCommand, SyntheticsClient,
} from '@aws-sdk/client-synthetics';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- constants

const NS = 'AWS::Synthetics::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const TEMPLATE_ACCOUNT = '123456789012';
const FOREIGN_ACCOUNT = '999999999999';

export type Kind = 'canary' | 'group';
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Canary`]: 'canary',
  [`${NS}Group`]: 'group',
};

/** 本物の AWS（2026-12-17 us-east-1 DescribeRuntimeVersions）にあってエミュレータ 1.0.1111 に無い版の読み替え先。 */
export function runtimeStandIn(v: string, where: string): string {
  let m = /^syn-nodejs-puppeteer-(\d+)\.(\d+)$/.exec(v);
  if (m && Number(m[1]) >= 12 && Number(m[1]) <= 19) return 'syn-nodejs-puppeteer-11.0';
  m = /^syn-nodejs-playwright-(\d+)\.(\d+)$/.exec(v);
  if (m && Number(m[1]) >= 4 && Number(m[1]) <= 9) return 'syn-nodejs-playwright-3.0';
  m = /^syn-python-selenium-(\d+)\.(\d+)$/.exec(v);
  if (m && Number(m[1]) >= 6 && Number(m[1]) <= 14) return 'syn-python-selenium-5.1';
  if (/^syn-(nodejs|java)-\d+\.\d+$/.test(v) && !/^syn-nodejs-2\.[0-2]$/.test(v)) {
    throw new MapperError(`${where}: runtime ${v} has no stand-in in emulator 1.0.1111 (it lists no syn-nodejs-3+ or syn-java runtime)`);
  }
  return v;
}

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics and accounts

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

export function localizeAccounts(s: string): string {
  return s.split(EMULATOR_ACCOUNT).join(FOREIGN_ACCOUNT).split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);
}

const hex = (id: string, n: number) => Buffer.from(id).toString('hex').padEnd(n, '0').slice(0, n);

/** テンプレートの外の前提リソースの代役（エミュレータは引かない。実測）。 */
function refValue(resources: Record<string, any>, id: string, attr?: string): string {
  if (attr === undefined && PSEUDO[id] !== undefined) return PSEUDO[id];
  const r = resources[id];
  const type = String(r?.Type ?? '');
  const p = isObj(r?.Properties) ? r.Properties : {};
  const lit = (k: string, dflt: string) => (typeof p[k] === 'string' ? localizeAccounts(p[k]) : dflt);
  const acct = EMULATOR_ACCOUNT;
  switch (type) {
    case `${NS}Canary`:
      if (attr === undefined) return lit('Name', id.toLowerCase());
      if (attr === 'Id') return `${hex(id, 8)}-0000-4000-8000-000000000000`;
      break;
    case `${NS}Group`:
      if (attr === undefined) return lit('Name', id);
      if (attr === 'Id') return hex(id, 12);
      break;
    case 'AWS::IAM::Role':
      if (attr === 'Arn') return `arn:aws:iam::${acct}:role/${lit('RoleName', id)}`;
      if (attr === undefined) return lit('RoleName', id);
      break;
    case 'AWS::Lambda::LayerVersion':
      if (attr === undefined || attr === 'LayerVersionArn') return `arn:aws:lambda:${REGION}:${acct}:layer:${lit('LayerName', id)}:1`;
      break;
    case 'AWS::S3::Bucket':
      if (attr === undefined) return lit('BucketName', id.toLowerCase());
      if (attr === 'Arn') return `arn:aws:s3:::${lit('BucketName', id.toLowerCase())}`;
      break;
    case 'AWS::KMS::Key':
      if (attr === undefined || attr === 'KeyId') return `${hex(id, 8)}-0000-4000-8000-000000000000`;
      if (attr === 'Arn') return `arn:aws:kms:${REGION}:${acct}:key/${hex(id, 8)}-0000-4000-8000-000000000000`;
      break;
    case 'AWS::EC2::VPC':
      if (attr === undefined || attr === 'VpcId') return `vpc-${hex(id, 17)}`;
      break;
    case 'AWS::EC2::Subnet':
      if (attr === undefined || attr === 'SubnetId') return `subnet-${hex(id, 17)}`;
      break;
    case 'AWS::EC2::SecurityGroup':
      if (attr === undefined || attr === 'GroupId') return `sg-${hex(id, 17)}`;
      break;
    default:
  }
  throw new MapperError(`reference to ${id}${attr ? `.${attr}` : ''} (${type || 'not in template'}) is not supported`);
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (typeof v === 'string') return localizeAccounts(v);
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') return refValue(resources, String(v.Ref));
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const a = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(a) ? a : String(a).split('.');
    return refValue(resources, String(id), String(attr));
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    const s = v['Fn::Sub'];
    if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return localizeAccounts(s).replace(/\$\{([^}!]+)\}/g, (_m, name: string) => {
      const [id, attr] = name.split('.');
      return refValue(resources, id, attr);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const [sep, parts] = v['Fn::Join'] ?? [];
    if (typeof sep !== 'string' || !Array.isArray(parts)) throw new MapperError(`${where}: malformed Fn::Join`);
    return parts.map((x, i) => {
      const r = resolveValue(x, resources, `${where}[${i}]`);
      if (typeof r !== 'string') throw new MapperError(`${where}: Fn::Join of a non-string`);
      return r;
    }).join(sep);
  }
  if (keys.some((k) => k === 'Ref' || k.startsWith('Fn::'))) throw new MapperError(`${where}: unsupported intrinsic ${keys.join(',')}`);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) out[k] = resolveValue(x, resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- mapper helpers

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}
function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}
/** CloudFormation は数値・真偽値を文字列で書いても型に合わせて送る。 */
function num(v: unknown, where: string): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}
function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}
function obj(v: unknown, where: string): Record<string, any> {
  if (isObj(v)) return v;
  throw new MapperError(`${where}: not an object`);
}
function list(v: unknown, where: string): unknown[] {
  if (Array.isArray(v)) return v;
  throw new MapperError(`${where}: not a list`);
}
const strList = (v: unknown, where: string): string[] => list(v, where).map((x, i) => str(x, `${where}[${i}]`));

export function kvMap(v: unknown, where: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [i, t] of list(v, where).entries()) {
    const o = obj(t, `${where}[${i}]`);
    only(o, ['Key', 'Value'], `${where}[${i}]`);
    const k = str(o.Key, `${where}[${i}].Key`);
    if (k in out) throw new MapperError(`${where}: duplicate Key ${JSON.stringify(k)}`);
    out[k] = str(o.Value, `${where}[${i}].Value`);
  }
  return out;
}

function mapVpc(v: unknown, where: string): Record<string, unknown> {
  const o = obj(v, where);
  only(o, ['VpcId', 'SubnetIds', 'SecurityGroupIds', 'Ipv6AllowedForDualStack'], where);
  const out: Record<string, unknown> = {};
  if (o.SubnetIds !== undefined) out.SubnetIds = strList(o.SubnetIds, `${where}.SubnetIds`);
  if (o.SecurityGroupIds !== undefined) out.SecurityGroupIds = strList(o.SecurityGroupIds, `${where}.SecurityGroupIds`);
  if (o.Ipv6AllowedForDualStack !== undefined) out.Ipv6AllowedForDualStack = bool(o.Ipv6AllowedForDualStack, `${where}.Ipv6AllowedForDualStack`);
  return out;
}

/** Code.Script を置くファイル名（ハンドラと同じ）。 */
export function scriptFileName(runtime: string, handler: string | undefined): string {
  const h = handler ?? 'index.handler';
  const file = h.includes('.') ? h.slice(0, h.lastIndexOf('.')) : h;
  if (runtime.startsWith('syn-python-')) return `python/${file}.py`;
  if (runtime.startsWith('syn-nodejs-playwright-')) return `${file}.js`;
  return `nodejs/node_modules/${file}.js`;
}

function mapCode(v: unknown, runtime: string, where: string): Record<string, unknown> {
  const o = obj(v, where);
  only(o, ['S3Bucket', 'S3Key', 'S3ObjectVersion', 'Script', 'Handler', 'Dependencies', 'BlueprintTypes'], where);
  const out: Record<string, unknown> = {};
  if (o.S3Bucket !== undefined) out.S3Bucket = str(o.S3Bucket, `${where}.S3Bucket`);
  if (o.S3Key !== undefined) out.S3Key = str(o.S3Key, `${where}.S3Key`);
  if (o.S3ObjectVersion !== undefined) out.S3Version = str(o.S3ObjectVersion, `${where}.S3ObjectVersion`);
  if (o.Handler !== undefined) out.Handler = str(o.Handler, `${where}.Handler`);
  if (o.Script !== undefined) {
    out.ZipFile = { name: scriptFileName(runtime, out.Handler as string | undefined), text: str(o.Script, `${where}.Script`) };
  }
  if (o.BlueprintTypes !== undefined) out.BlueprintTypes = strList(o.BlueprintTypes, `${where}.BlueprintTypes`);
  if (o.Dependencies !== undefined) {
    out.Dependencies = list(o.Dependencies, `${where}.Dependencies`).map((d, i) => {
      const w = `${where}.Dependencies[${i}]`;
      const x = obj(d, w);
      only(x, ['Type', 'Reference'], w);
      return { ...(x.Type === undefined ? {} : { Type: str(x.Type, `${w}.Type`) }), Reference: str(x.Reference, `${w}.Reference`) };
    });
  }
  return out;
}

const CANARY_FIELDS = ['Name', 'Code', 'ArtifactS3Location', 'ArtifactConfig', 'Schedule', 'ExecutionRoleArn', 'RuntimeVersion',
  'SuccessRetentionPeriod', 'FailureRetentionPeriod', 'Tags', 'VPCConfig', 'RunConfig', 'StartCanaryAfterCreation',
  'DeleteLambdaResourcesOnCanaryDeletion', 'ResourcesToReplicateTags', 'ProvisionedResourceCleanup', 'KmsKeyArn',
  'DryRunAndUpdate', 'BrowserConfigs', 'Replicas'];

export interface CanaryCall {
  readonly create: Record<string, any>;
  readonly start: boolean;
}

export function mapCanary(p: Record<string, any>, where: string): CanaryCall {
  only(p, CANARY_FIELDS, where);
  const c: Record<string, any> = {};
  if (p.Name !== undefined) c.Name = str(p.Name, `${where}.Name`);
  const runtime = p.RuntimeVersion === undefined ? undefined : runtimeStandIn(str(p.RuntimeVersion, `${where}.RuntimeVersion`), `${where}.RuntimeVersion`);
  if (p.Code !== undefined) c.Code = mapCode(p.Code, runtime ?? '', `${where}.Code`);
  if (p.ArtifactS3Location !== undefined) c.ArtifactS3Location = str(p.ArtifactS3Location, `${where}.ArtifactS3Location`);
  if (p.ExecutionRoleArn !== undefined) c.ExecutionRoleArn = str(p.ExecutionRoleArn, `${where}.ExecutionRoleArn`);
  if (p.Schedule !== undefined) {
    const w = `${where}.Schedule`;
    const s = obj(p.Schedule, w);
    only(s, ['Expression', 'DurationInSeconds', 'RetryConfig'], w);
    const o: Record<string, unknown> = {};
    if (s.Expression !== undefined) o.Expression = str(s.Expression, `${w}.Expression`);
    if (s.DurationInSeconds !== undefined) o.DurationInSeconds = num(s.DurationInSeconds, `${w}.DurationInSeconds`);
    if (s.RetryConfig !== undefined) {
      const r = obj(s.RetryConfig, `${w}.RetryConfig`);
      only(r, ['MaxRetries'], `${w}.RetryConfig`);
      o.RetryConfig = r.MaxRetries === undefined ? {} : { MaxRetries: num(r.MaxRetries, `${w}.RetryConfig.MaxRetries`) };
    }
    c.Schedule = o;
  }
  if (p.RunConfig !== undefined) {
    const w = `${where}.RunConfig`;
    const r = obj(p.RunConfig, w);
    only(r, ['TimeoutInSeconds', 'MemoryInMB', 'EphemeralStorage', 'ActiveTracing', 'EnvironmentVariables'], w);
    const o: Record<string, unknown> = {};
    for (const k of ['TimeoutInSeconds', 'MemoryInMB', 'EphemeralStorage']) if (r[k] !== undefined) o[k] = num(r[k], `${w}.${k}`);
    if (r.ActiveTracing !== undefined) o.ActiveTracing = bool(r.ActiveTracing, `${w}.ActiveTracing`);
    if (r.EnvironmentVariables !== undefined) {
      const e = obj(r.EnvironmentVariables, `${w}.EnvironmentVariables`);
      o.EnvironmentVariables = Object.fromEntries(Object.entries(e).map(([k, x]) => [k, str(x, `${w}.EnvironmentVariables.${k}`)]));
    }
    c.RunConfig = o;
  }
  if (p.SuccessRetentionPeriod !== undefined) c.SuccessRetentionPeriodInDays = num(p.SuccessRetentionPeriod, `${where}.SuccessRetentionPeriod`);
  if (p.FailureRetentionPeriod !== undefined) c.FailureRetentionPeriodInDays = num(p.FailureRetentionPeriod, `${where}.FailureRetentionPeriod`);
  if (runtime !== undefined) c.RuntimeVersion = runtime;
  if (p.VPCConfig !== undefined) c.VpcConfig = mapVpc(p.VPCConfig, `${where}.VPCConfig`);
  if (p.ResourcesToReplicateTags !== undefined) c.ResourcesToReplicateTags = strList(p.ResourcesToReplicateTags, `${where}.ResourcesToReplicateTags`);
  if (p.ProvisionedResourceCleanup !== undefined) c.ProvisionedResourceCleanup = str(p.ProvisionedResourceCleanup, `${where}.ProvisionedResourceCleanup`);
  if (p.BrowserConfigs !== undefined) {
    c.BrowserConfigs = list(p.BrowserConfigs, `${where}.BrowserConfigs`).map((b, i) => {
      const w = `${where}.BrowserConfigs[${i}]`;
      const o = obj(b, w);
      only(o, ['BrowserType'], w);
      return o.BrowserType === undefined ? {} : { BrowserType: str(o.BrowserType, `${w}.BrowserType`) };
    });
  }
  if (p.Replicas !== undefined) {
    c.AddReplicaLocations = list(p.Replicas, `${where}.Replicas`).map((x, i) => {
      const w = `${where}.Replicas[${i}]`;
      const o = obj(x, w);
      only(o, ['Location', 'VpcConfig', 'KmsKeyArn'], w);
      const out: Record<string, unknown> = {};
      if (o.Location !== undefined) out.Location = str(o.Location, `${w}.Location`);
      if (o.VpcConfig !== undefined) out.VpcConfig = mapVpc(o.VpcConfig, `${w}.VpcConfig`);
      if (o.KmsKeyArn !== undefined) out.KmsKeyArn = str(o.KmsKeyArn, `${w}.KmsKeyArn`);
      return out;
    });
  }
  if (p.Tags !== undefined) c.Tags = kvMap(p.Tags, `${where}.Tags`);
  if (p.ArtifactConfig !== undefined) {
    const w = `${where}.ArtifactConfig`;
    const a = obj(p.ArtifactConfig, w);
    only(a, ['S3Encryption'], w);
    const o: Record<string, unknown> = {};
    if (a.S3Encryption !== undefined) {
      const e = obj(a.S3Encryption, `${w}.S3Encryption`);
      only(e, ['EncryptionMode', 'KmsKeyArn'], `${w}.S3Encryption`);
      const s: Record<string, unknown> = {};
      if (e.EncryptionMode !== undefined) s.EncryptionMode = str(e.EncryptionMode, `${w}.S3Encryption.EncryptionMode`);
      if (e.KmsKeyArn !== undefined) s.KmsKeyArn = str(e.KmsKeyArn, `${w}.S3Encryption.KmsKeyArn`);
      o.S3Encryption = s;
    }
    c.ArtifactConfig = o;
  }
  if (p.KmsKeyArn !== undefined) c.KmsKeyArn = str(p.KmsKeyArn, `${where}.KmsKeyArn`);
  const start = p.StartCanaryAfterCreation === undefined ? false : bool(p.StartCanaryAfterCreation, `${where}.StartCanaryAfterCreation`);
  if (p.DeleteLambdaResourcesOnCanaryDeletion !== undefined) bool(p.DeleteLambdaResourcesOnCanaryDeletion, `${where}.DeleteLambdaResourcesOnCanaryDeletion`);
  if (p.DryRunAndUpdate !== undefined) bool(p.DryRunAndUpdate, `${where}.DryRunAndUpdate`);
  return { create: c, start };
}

export interface GroupCall {
  readonly create: Record<string, any>;
  readonly resourceArns: string[];
}

export function mapGroup(p: Record<string, any>, where: string): GroupCall {
  only(p, ['Name', 'Tags', 'ResourceArns'], where);
  const c: Record<string, any> = {};
  if (p.Name !== undefined) c.Name = str(p.Name, `${where}.Name`);
  if (p.Tags !== undefined) c.Tags = kvMap(p.Tags, `${where}.Tags`);
  return { create: c, resourceArns: p.ResourceArns === undefined ? [] : strList(p.ResourceArns, `${where}.ResourceArns`) };
}

export interface ResourceCall {
  readonly kind: Kind;
  readonly logicalId: string;
  readonly input: CanaryCall | GroupCall;
}

export interface SyntheticsApiInput {
  readonly calls: ResourceCall[];
}

/** 代役で済ませるテンプレートの前提リソース（作らない）。 */
const STAND_IN_TYPES = new Set(['AWS::IAM::Role', 'AWS::IAM::Policy', 'AWS::IAM::ManagedPolicy', 'AWS::Lambda::LayerVersion', 'AWS::S3::Bucket',
  'AWS::S3::BucketPolicy', 'AWS::KMS::Key', 'AWS::EC2::VPC', 'AWS::EC2::Subnet', 'AWS::EC2::SecurityGroup']);

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (!kind) throw new MapperError(`${logicalId}: ${type} is not a Synthetics resource`);
  const p = obj(resolveValue(props ?? {}, resources, logicalId), `${logicalId}.Properties`);
  return { kind, logicalId, input: kind === 'canary' ? mapCanary(p, logicalId) : mapGroup(p, logicalId) };
}

export function toApiInput(template: any): SyntheticsApiInput {
  const resources: Record<string, any> = template?.Resources ?? {};
  const unsupported = Object.entries(resources).filter(([, r]) => !KIND_OF[r?.Type] && !STAND_IN_TYPES.has(r?.Type)).map(([id, r]) => `${id} (${r?.Type})`);
  if (unsupported.length) throw new MapperError(`unsupported resources: ${unsupported.sort().join(', ')}`);
  const ids = Object.keys(resources).sort();
  const canaries = ids.filter((id) => KIND_OF[resources[id].Type] === 'canary');
  const groups = ids.filter((id) => KIND_OF[resources[id].Type] === 'group');
  if (!canaries.length && !groups.length) throw new MapperError('no Synthetics resource in the template');
  return { calls: [...canaries, ...groups].map((id) => mapResource(resources[id].Type, resources[id].Properties, id, resources)) };
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, SyntheticsClient>();
function client(conn: EmulatorConnection): SyntheticsClient {
  let c = clientCache.get(conn);
  if (!c) {
    c = new SyntheticsClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

class Rejected extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}
class Stuck extends Error {
  constructor(readonly stage: string, readonly code: string, message: string) { super(message); }
}

/** エミュレータが「この機能は無い」と断る文面（AddReplicaLocations など）。AWS の判定ではないので inconclusive。 */
const UNSUPPORTED_RE = /is not supported: this emulator/;

async function step<T>(stage: string, logicalId: string, f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch (e) {
    if (e instanceof Rejected || e instanceof Stuck) throw e;
    const se = serviceError(e);
    if (!se) {
      const name = String((e as any)?.name ?? '');
      if (/ValidationError|ParamValidation/.test(name)) throw new Rejected(name, `${logicalId}: ${name}: ${(e as Error).message}`);
      throw new Stuck(stage, '', String((e as Error)?.message ?? e));
    }
    if (se.status === 501 || se.code === 'NotImplemented') throw new Stuck('emulator-501', se.code, se.message);
    if (UNSUPPORTED_RE.test(se.message)) throw new Stuck('emulator-unsupported', se.code, se.message);
    throw new Rejected(se.code, `${logicalId}: ${se.code}: ${se.message}`);
  }
}

async function readStage<T>(stage: string, f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch (e) {
    const se = serviceError(e);
    throw new Stuck(stage, se?.code ?? '', se?.message ?? String((e as Error)?.message ?? e));
  }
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

/** 往復比較用: GetCanary が返さない書き込み専用の項目（コード本体、環境変数、作成時だけのもの）を外す。 */
export function canaryView(create: Record<string, any>): Record<string, unknown> {
  const v = clone({ ...create, Code: undefined }) as Record<string, any>;
  if (create.Code?.Handler !== undefined) v.Code = { Handler: create.Code.Handler };
  if (isObj(v.RunConfig)) delete v.RunConfig.EnvironmentVariables;
  delete v.ResourcesToReplicateTags;
  delete v.AddReplicaLocations;
  if (Array.isArray(v.BrowserConfigs) && v.BrowserConfigs.length === 0) delete v.BrowserConfigs;
  return canonicalJson(v) as Record<string, unknown>;
}

const PENDING = new Set(['CREATING', 'UPDATING', 'STARTING', 'STOPPING']);

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: SyntheticsApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = client(conn);
  const canaries: string[] = [];
  const groups: string[] = [];
  const mismatches: string[] = [];
  // 名前の読み替え（元 -> 乱数）。ResourceArns の中の元の名前も同じく読み替える
  const rename: Record<string, string> = {};
  const fresh = (n: unknown) => {
    if (typeof n !== 'string' || n === '') return n;
    rename[n] ??= rerandomize(n);
    return rename[n];
  };
  const waitCanary = async (logicalId: string, name: string) => {
    let st: any;
    for (let i = 0; i < 60; i++) {
      st = (await readStage('get-canary', () => c.send(new GetCanaryCommand({ Name: name })))).Canary?.Status;
      if (!PENDING.has(String(st?.State))) break;
      await sleep(i < 10 ? 100 : 500);
    }
    if (PENDING.has(String(st?.State))) throw new Stuck('wait-canary', String(st?.State), `${logicalId}: canary still ${st?.State}`);
    if (st?.State === 'ERROR') throw new Rejected('canary ERROR', `${logicalId}: canary status ERROR. Reason: ${st?.StateReason ?? ''}`);
  };
  try {
    try {
      for (const k of api.calls) {
        if (k.kind === 'canary') {
          const { create, start } = k.input as CanaryCall;
          const sent: Record<string, any> = clone({ ...create, Code: undefined });
          sent.Name = fresh(create.Name);
          if (create.Code !== undefined) {
            sent.Code = { ...create.Code };
            if (create.Code.ZipFile !== undefined) sent.Code.ZipFile = zipOne(create.Code.ZipFile.name, create.Code.ZipFile.text);
          }
          await step('create-canary', k.logicalId, () => c.send(new CreateCanaryCommand(sent as any)));
          canaries.push(sent.Name);
          await waitCanary(k.logicalId, sent.Name);
          if (start) {
            await step('start-canary', k.logicalId, () => c.send(new StartCanaryCommand({ Name: sent.Name })));
            await waitCanary(k.logicalId, sent.Name);
          }
          const got = (await readStage('get-canary', () => c.send(new GetCanaryCommand({ Name: sent.Name })))).Canary;
          mismatches.push(...subsetMismatches(canaryView({ ...create, Name: sent.Name }), canonicalJson(got), `${k.logicalId}.`));
        } else {
          const { create, resourceArns } = k.input as GroupCall;
          const sent = { ...create, Name: fresh(create.Name) };
          const r = await step('create-group', k.logicalId, () => c.send(new CreateGroupCommand(sent as any)));
          const gid = String(r.Group?.Id ?? sent.Name);
          groups.push(gid);
          const arns = resourceArns.map((a) => a.replace(/(:canary:)(.+)$/, (_m, pre: string, n: string) => `${pre}${rename[n] ?? n}`));
          for (const arn of arns) {
            await step('associate-resource', k.logicalId, () => c.send(new AssociateResourceCommand({ GroupIdentifier: gid, ResourceArn: arn })));
          }
          const got = (await readStage('get-group', () => c.send(new GetGroupCommand({ GroupIdentifier: gid })))).Group;
          mismatches.push(...subsetMismatches(canonicalJson(sent), canonicalJson(got), `${k.logicalId}.`));
          const res = await readStage('list-group-resources', () => c.send(new ListGroupResourcesCommand({ GroupIdentifier: gid })));
          mismatches.push(...subsetMismatches([...new Set(arns)].sort(), [...(res.Resources ?? [])].sort(), `${k.logicalId}.ResourceArns`));
        }
      }
    } catch (e) {
      if (e instanceof Rejected) return { outcome: 'rejected', errorCode: e.code, errorMessage: e.message };
      if (e instanceof Stuck) return { outcome: 'inconclusive', stage: e.stage, errorCode: e.code, errorMessage: e.message };
      const se = serviceError(e);
      return { outcome: 'inconclusive', stage: 'describe', errorCode: se?.code ?? '', errorMessage: se?.message ?? String((e as Error)?.message ?? e) };
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const g of groups.reverse()) await c.send(new DeleteGroupCommand({ GroupIdentifier: g })).catch(() => undefined);
    for (const n of canaries.reverse()) {
      const st = await c.send(new GetCanaryCommand({ Name: n })).then((r) => r.Canary?.Status?.State, () => undefined);
      if (st === 'RUNNING') {
        await c.send(new StopCanaryCommand({ Name: n })).catch(() => undefined);
        for (let i = 0; i < 20; i++) {
          const s = await c.send(new GetCanaryCommand({ Name: n })).then((r) => r.Canary?.Status?.State, () => undefined);
          if (!PENDING.has(String(s)) && s !== 'RUNNING') break;
          await sleep(200);
        }
      }
      await c.send(new DeleteCanaryCommand({ Name: n, DeleteLambda: true })).catch(() => undefined);
    }
  }
}

// ---------------------------------------------------------------- template helpers

export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined);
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

/** キャナリー名の値域の代表（長さの境界 21 / 255 と文字種）。 */
const NAME_SAMPLES = ['', 'a', 'A', 'a-b_c', 'a.b', 'a b', 'ab/c', '-a', '_a', '0a', 'a'.repeat(21), 'a'.repeat(22), 'a'.repeat(255), 'a'.repeat(256)];
const GROUP_NAME_SAMPLES = ['', 'a', 'A', 'a-b_c', 'a.b', 'a b', 'a'.repeat(64), 'a'.repeat(65)];

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(kind: Kind, base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k): k is string => typeof k === 'string');
    if (key === undefined) continue;
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number') for (const n of [v - 1, v + 1, 0, -1]) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string') {
      if (at.length === 1 && key === 'Name') {
        for (const s of kind === 'canary' ? NAME_SAMPLES : GROUP_NAME_SAMPLES) if (s !== v) yield ['name', setAt(base, at, s)];
      } else if (v !== '') {
        yield ['empty-string', setAt(base, at, '')];
      }
    }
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

const SUB = (s: string) => ({ 'Fn::Sub': s });
const RATE = ['rate(0 minute)', 'rate(1 minute)', 'rate(1 minutes)', 'rate(2 minute)', 'rate(2 minutes)', 'rate(5 minutes)', 'rate(59 minutes)',
  'rate(60 minutes)', 'rate(61 minutes)', 'rate(1 hour)', 'rate(1 hours)', 'rate(2 hours)', 'rate(1 day)', 'rate(0 minutes)', 'rate(-1 minutes)',
  'rate(1.5 minutes)', 'rate(5 Minutes)', 'rate(5minutes)', 'Rate(5 minutes)', 'rate( 5 minutes )', 'rate(5 seconds)'];
const CRON = ['cron(0/5 * * * ? *)', 'cron(0 0 * * ? *)', 'cron(* * * * ? *)', 'cron(0 0 * * *)', 'cron(0 0 1 * 1 *)', 'cron(0 0 * * ? 2099)', 'cron(bogus)', ''];
const RUNTIMES = ['syn-nodejs-puppeteer-17.0', 'syn-nodejs-puppeteer-9.1', 'syn-nodejs-puppeteer-7.0', 'syn-nodejs-puppeteer-6.2', 'syn-nodejs-puppeteer-3.9',
  'syn-nodejs-playwright-3.0', 'syn-nodejs-playwright-9.1', 'syn-python-selenium-12.0', 'syn-python-selenium-5.1', 'syn-python-selenium-1.0',
  'syn-nodejs-2.2', 'syn-1.0', 'syn-nodejs-puppeteer-99.0', 'syn-nodejs-puppeteer', 'SYN-NODEJS-PUPPETEER-17.0', 'syn-nodejs-puppeteer-17.0 '];
const ARTIFACT_LOCATIONS = ['s3://cdkpf-fixtures-${AWS::AccountId}', 's3://cdkpf-fixtures-${AWS::AccountId}/', 'cdkpf-fixtures-${AWS::AccountId}/x',
  's3://', 's3://Bad_Bucket/x', 'https://cdkpf-fixtures-${AWS::AccountId}.s3.amazonaws.com/x', 's3://cdkpf-fixtures-${AWS::AccountId}/a//b'];
const HANDLERS = ['index.handler', 'index', 'handler', '.handler', 'index.', 'a/b.handler', 'index.handler.x', 'pageLoadBlueprint.handler', ''];

/** トップレベルに足す・入れ替える項目（書かれていない側も）。 */
const ADDS: Readonly<Record<Kind, [Path, unknown[]][]>> = {
  canary: [
    [['Schedule', 'DurationInSeconds'], ['0', '1', '60', '3600', '31622400', '31622401', '-1']],
    [['Schedule', 'RetryConfig'], [{ MaxRetries: 0 }, { MaxRetries: 1 }, { MaxRetries: 2 }, { MaxRetries: 3 }, { MaxRetries: -1 }]],
    [['RunConfig', 'TimeoutInSeconds'], [2, 3, 59, 60, 61, 840, 841, 900, 901]],
    [['RunConfig', 'MemoryInMB'], [959, 960, 1000, 1024, 1472, 3008, 3009, 10240, 10241]],
    [['RunConfig', 'EphemeralStorage'], [511, 512, 1024, 1023, 5120, 5121, 10240, 10241]],
    [['RunConfig', 'ActiveTracing'], [true, false]],
    [['RunConfig', 'EnvironmentVariables'], [{ K: 'v' }, { k: 'v' }, { '1K': 'v' }, { 'A-B': 'v' }, { K: '' }, {}, { AWS_REGION: 'x' }, { LAMBDA_TASK_ROOT: 'x' }]],
    [['SuccessRetentionPeriod'], [0, 1, 31, 455, 456]],
    [['FailureRetentionPeriod'], [0, 1, 31, 455, 456]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }], [{ Key: '', Value: 'v' }], [{ Key: 'k', Value: '' }]]],
    [['ProvisionedResourceCleanup'], ['AUTOMATIC', 'OFF', 'automatic', 'BOGUS']],
    [['ResourcesToReplicateTags'], [['lambda-function'], ['LAMBDA_FUNCTION'], ['bogus'], []]],
    [['BrowserConfigs'], [[{ BrowserType: 'CHROME' }], [{ BrowserType: 'FIREFOX' }], [{ BrowserType: 'CHROME' }, { BrowserType: 'FIREFOX' }],
      [{ BrowserType: 'CHROME' }, { BrowserType: 'CHROME' }], [{ BrowserType: 'SAFARI' }], []]],
    [['ArtifactConfig'], [{ S3Encryption: { EncryptionMode: 'SSE_S3' } }, { S3Encryption: { EncryptionMode: 'SSE_KMS', KmsKeyArn: SUB('arn:aws:kms:us-east-1:${AWS::AccountId}:key/1234abcd-12ab-34cd-56ef-1234567890ab') } },
      { S3Encryption: { EncryptionMode: 'SSE_S3', KmsKeyArn: SUB('arn:aws:kms:us-east-1:${AWS::AccountId}:key/1234abcd-12ab-34cd-56ef-1234567890ab') } },
      { S3Encryption: { EncryptionMode: 'SSE_KMS', KmsKeyArn: 'not-an-arn' } }, { S3Encryption: {} }, {}]],
    [['KmsKeyArn'], [SUB('arn:aws:kms:us-east-1:${AWS::AccountId}:key/1234abcd-12ab-34cd-56ef-1234567890ab'), 'not-an-arn']],
    [['Code', 'BlueprintTypes'], [['multi-checks'], ['bogus'], []]],
    [['Code', 'Dependencies'], [[{ Type: 'LambdaLayer', Reference: SUB('arn:aws:lambda:us-east-1:${AWS::AccountId}:layer:cdkpf-l:1') }],
      [{ Reference: SUB('arn:aws:lambda:us-east-1:${AWS::AccountId}:layer:cdkpf-l:1') }], [{ Type: 'Bogus', Reference: 'x' }], []]],
    [['Code', 'S3ObjectVersion'], ['v1']],
    [['Replicas'], [[{ Location: 'us-west-2' }]]],
  ],
  group: [
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }]]],
    [['ResourceArns'], [[], ['not-an-arn'], [SUB('arn:aws:synthetics:us-east-1:${AWS::AccountId}:canary:nosuch')]]],
  ],
};

function* gAdds(kind: Kind, base: P): Gen {
  for (const [at, vals] of ADDS[kind]) {
    for (const v of vals) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['add', setAt(base, at, v)];
  }
  if (kind !== 'canary') return;
  for (const e of [...RATE, ...CRON]) yield ['schedule', setAt(base, ['Schedule', 'Expression'], e)];
  // 頻度と実行時間の上限の組（rate(1 minute) で 60 秒まで、など）
  for (const e of ['rate(1 minute)', 'rate(2 minutes)', 'rate(15 minutes)', 'rate(1 hour)', 'cron(0/5 * * * ? *)']) {
    for (const t of [60, 61, 120, 121, 840, 841]) yield ['schedule-timeout', setAt(setAt(base, ['Schedule', 'Expression'], e), ['RunConfig', 'TimeoutInSeconds'], t)];
  }
  for (const r of RUNTIMES) yield ['runtime', setAt(base, ['RuntimeVersion'], r)];
  for (const a of ARTIFACT_LOCATIONS) yield ['artifact-location', setAt(base, ['ArtifactS3Location'], a.includes('${') ? SUB(a) : a)];
  for (const h of HANDLERS) yield ['handler', setAt(base, ['Code', 'Handler'], h)];
  yield ['code-shape', setAt(base, ['Code'], { Handler: 'index.handler', S3Bucket: SUB('cdkpf-fixtures-${AWS::AccountId}'), S3Key: 'canary.zip' })];
  yield ['code-shape', setAt(base, ['Code'], { Handler: 'index.handler', S3Key: 'canary.zip' })];
  yield ['code-shape', setAt(base, ['Code'], { BlueprintTypes: ['multi-checks'], Script: '{}' })];
  yield ['code-shape', setAt(base, ['Code'], { Script: 'exports.handler = async () => {};' })];
  yield ['code-shape', setAt(base, ['Code'], {})];
  yield ['execution-role', setAt(base, ['ExecutionRoleArn'], 'arn:aws:iam::999999999999:role/cdkpf-nosuch-role')];
  yield ['execution-role', setAt(base, ['ExecutionRoleArn'], 'not-an-arn')];
  yield ['vpc', setAt(base, ['VPCConfig'], { SubnetIds: ['subnet-0123456789abcdef0'], SecurityGroupIds: ['sg-0123456789abcdef0'] })];
  yield ['vpc', setAt(base, ['VPCConfig'], { SubnetIds: [], SecurityGroupIds: [] })];
  yield ['vpc', setAt(base, ['VPCConfig'], { SubnetIds: ['subnet-0123456789abcdef0'], SecurityGroupIds: [] })];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const synthetics: ApiFamily = {
  name: 'synthetics',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-synthetics-')).sort(),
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
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gValues(kind, base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gAdds(kind, base)) yield [k, withProps(pass, id, p)];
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
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
