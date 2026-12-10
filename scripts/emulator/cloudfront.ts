/**
 * emulator-sweep の CloudFront ファミリー。CloudFormation のスタックはデプロイしない。テンプレートの CloudFront リソースを
 * 参照の順（Ref / Fn::GetAtt でたどる）に API で作り、Get で読み戻し、作った逆順に消す:
 *   AWS::CloudFront::PublicKey                  -> CreatePublicKey（CallerReference は呼ぶたびに乱数）/ GetPublicKeyConfig
 *   AWS::CloudFront::KeyGroup                   -> CreateKeyGroup / GetKeyGroupConfig
 *   AWS::CloudFront::KeyValueStore              -> CreateKeyValueStore / DescribeKeyValueStore
 *   AWS::CloudFront::Function                   -> CreateFunction（+ AutoPublish なら PublishFunction）/ DescribeFunction + GetFunction
 *   AWS::CloudFront::CachePolicy / OriginRequestPolicy / ResponseHeadersPolicy -> Create* / Get*Config
 *   AWS::CloudFront::OriginAccessControl        -> CreateOriginAccessControl / GetOriginAccessControlConfig
 *   AWS::CloudFront::CloudFrontOriginAccessIdentity -> CreateCloudFrontOriginAccessIdentity / Get...Config
 *   AWS::CloudFront::RealtimeLogConfig          -> CreateRealtimeLogConfig / GetRealtimeLogConfig
 *   AWS::CloudFront::VpcOrigin                  -> CreateVpcOrigin / GetVpcOrigin
 *   AWS::CloudFront::AnycastIpList              -> CreateAnycastIpList / GetAnycastIpList
 *   AWS::CloudFront::ContinuousDeploymentPolicy -> CreateContinuousDeploymentPolicy / GetContinuousDeploymentPolicyConfig
 *   AWS::CloudFront::Distribution               -> CreateDistribution（Tags があれば CreateDistributionWithTags）/
 *                                                  GetDistributionConfig。消すときは Enabled: false に UpdateDistribution してから
 *                                                  DeleteDistribution（DistributionNotDisabled の間は待って繰り返す）。
 * ほかの CloudFront のタイプ（ConnectionGroup、DistributionTenant、TrustStore など）は MapperError。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-cloudfront の *$ スキーマ）をたどって写す。CloudFront の API は一覧を
 * { Quantity, Items } で包むので、モデルが Items を持つ構造体のところに CloudFormation が素のリストを書いていれば包み、
 * Quantity は数える（OriginGroups のように CloudFormation も Quantity を書くところは、書いた値のまま送る）。それ以外の差は
 * CloudFormation のレジストリスキーマと SDK のモデルを機械的に突き合わせて見つけたもの（2026-12-10、client-cloudfront 3.1188.0）:
 *   名前の違い（RENAMES）: IPV6Enabled -> IsIPV6Enabled、OriginCustomHeaders -> CustomHeaders、OriginSSLProtocols ->
 *     OriginSslProtocols、ViewerCertificate の AcmCertificateArn / IamCertificateId / SslSupportMethod -> ACM... / IAM... / SSL...、
 *     GeoRestriction.Locations -> Items、KinesisStreamConfig の RoleArn / StreamArn -> RoleARN / StreamARN、
 *     ImportSource.SourceArn -> SourceARN
 *   形の違い: キャッシュ動作の CachedMethods は AllowedMethods.CachedMethods の中へ。TrustedSigners / TrustedKeyGroups の
 *     リストは { Enabled: 要素があるか, Quantity, Items }。
 *   CloudFormation が API の必須項目を埋める既定値（レジストリスキーマの default）: DistributionConfig.Comment ""、
 *     CustomOriginConfig の HTTPPort 80 / HTTPSPort 443、S3OriginConfig.OriginAccessIdentity ""、ForwardedValues.Cookies
 *     { Forward: none }、Logging の Enabled true / IncludeCookies false / Prefix ""、ForwardedValues を持つキャッシュ動作の
 *     MinTTL 0。CallerReference は呼ぶたびに乱数。
 *   レガシーの書き方（DistributionConfig の CNAMEs / CustomOrigin / S3Origin、ContinuousDeploymentPolicyConfig の
 *     Type / SingleHeaderPolicyConfig / SingleWeightPolicyConfig、Function の FunctionMetadata）は MapperError。
 * 数値と真偽値は CloudFormation と同じく文字列でも受け、API の型に直す（CustomErrorResponse.ResponseCode は逆に整数を文字列に）。
 *
 * 名前（ポリシー・関数・キーグループ・公開鍵・OAC・KVS・リアルタイムログ設定・VPC オリジン・Anycast IP リスト）はアカウントで
 * 一意なので、呼ぶたびに英数字だけを乱数に替える（同じ名前は同じ乱数に。長さとほかの文字は残すので、名前の形式の検査は効く）。
 *
 * 参照: Ref / Fn::GetAtt / Fn::Sub（${Logical} / ${Logical.Attr} / 擬似パラメータ）/ Fn::Join はトークンにし、作ったものの
 * 値に置き換える。CloudFront 以外のリソース（Lambda 関数とバージョン、IAM ロール、ELB、EC2 の足場）は作らない: 参照されたら
 * 形だけ合った値（ARN）に置き換える。エミュレータの CloudFront はそれらを引かない（1.0.1111 で実測: VPC オリジンの
 * ロードバランサー ARN は形式だけを見る）。テンプレートのアカウント 123456789012 と ${AWS::AccountId} はエミュレータの
 * アカウントに読み替える。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-cloudfront は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as cfSdk from '@aws-sdk/client-cloudfront';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CloudFrontClient,
  CreateAnycastIpListCommand, CreateCachePolicyCommand, CreateCloudFrontOriginAccessIdentityCommand,
  CreateContinuousDeploymentPolicyCommand, CreateDistributionCommand, CreateDistributionWithTagsCommand, CreateFunctionCommand,
  CreateKeyGroupCommand, CreateKeyValueStoreCommand, CreateOriginAccessControlCommand, CreateOriginRequestPolicyCommand,
  CreatePublicKeyCommand, CreateRealtimeLogConfigCommand, CreateResponseHeadersPolicyCommand, CreateVpcOriginCommand,
  DeleteAnycastIpListCommand, DeleteCachePolicyCommand, DeleteCloudFrontOriginAccessIdentityCommand,
  DeleteContinuousDeploymentPolicyCommand, DeleteDistributionCommand, DeleteFunctionCommand, DeleteKeyGroupCommand,
  DeleteKeyValueStoreCommand, DeleteOriginAccessControlCommand, DeleteOriginRequestPolicyCommand, DeletePublicKeyCommand,
  DeleteRealtimeLogConfigCommand, DeleteResponseHeadersPolicyCommand, DeleteVpcOriginCommand,
  DescribeFunctionCommand, DescribeKeyValueStoreCommand,
  GetAnycastIpListCommand, GetCachePolicyConfigCommand, GetCloudFrontOriginAccessIdentityConfigCommand,
  GetContinuousDeploymentPolicyConfigCommand, GetDistributionConfigCommand, GetFunctionCommand, GetKeyGroupConfigCommand,
  GetOriginAccessControlConfigCommand, GetOriginRequestPolicyConfigCommand, GetPublicKeyConfigCommand,
  GetRealtimeLogConfigCommand, GetResponseHeadersPolicyConfigCommand, GetVpcOriginCommand,
  PublishFunctionCommand, UpdateDistributionCommand,
} from '@aws-sdk/client-cloudfront';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const CF = 'AWS::CloudFront::';
export const DIST = `${CF}Distribution`;
const CACHE_POLICY = `${CF}CachePolicy`;
const ORP = `${CF}OriginRequestPolicy`;
const RHP = `${CF}ResponseHeadersPolicy`;
const FUNCTION = `${CF}Function`;
const KEY_GROUP = `${CF}KeyGroup`;
const PUBLIC_KEY = `${CF}PublicKey`;
const KVS = `${CF}KeyValueStore`;
const OAC = `${CF}OriginAccessControl`;
const OAI = `${CF}CloudFrontOriginAccessIdentity`;
const RTLOG = `${CF}RealtimeLogConfig`;
const VPC_ORIGIN = `${CF}VpcOrigin`;
const ANYCAST = `${CF}AnycastIpList`;
const CDP = `${CF}ContinuousDeploymentPolicy`;
export const CF_TYPES = [DIST, CACHE_POLICY, ORP, RHP, FUNCTION, KEY_GROUP, PUBLIC_KEY, KVS, OAC, OAI, RTLOG, VPC_ORIGIN, ANYCAST, CDP];

/** 作らずに、参照されたら形だけ合った値に置き換えるリソース（足場）。 */
const STAND_IN_TYPES = new Set([
  'AWS::IAM::Role', 'AWS::Lambda::Function', 'AWS::Lambda::Version', 'AWS::ElasticLoadBalancingV2::LoadBalancer',
  'AWS::ElasticLoadBalancingV2::Listener', 'AWS::EC2::VPC', 'AWS::EC2::Subnet', 'AWS::EC2::InternetGateway',
  'AWS::EC2::VPCGatewayAttachment', 'AWS::EC2::RouteTable', 'AWS::EC2::Route', 'AWS::EC2::SubnetRouteTableAssociation',
]);

const REGION = 'us-east-1';
/** テンプレートが自分のアカウントとして書く ID（エンジンの評価と同じ）。 */
const TEMPLATE_ACCOUNT = '123456789012';
const ACCOUNT_TOKEN = '${cdkpf:account}';
export const attToken = (id: string, attr: string) => `\${cdkpf:att:${id}:${attr}}`;
const TOKEN_RE = /\$\{cdkpf:att:([^:}]+):([^}]+)\}/g;
/** 呼ぶたびに乱数にする値（CallerReference）。 */
const CALLER_REF = '${cdkpf:caller-ref}';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': ACCOUNT_TOKEN,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** Ref の値になる属性（タイプごと）。 */
const REF_ATTR: Record<string, string> = {
  [DIST]: 'Id', [CACHE_POLICY]: 'Id', [ORP]: 'Id', [RHP]: 'Id', [FUNCTION]: 'FunctionARN', [KEY_GROUP]: 'Id',
  [PUBLIC_KEY]: 'Id', [KVS]: 'Name', [OAC]: 'Id', [OAI]: 'Id', [RTLOG]: 'Arn', [VPC_ORIGIN]: 'Id', [ANYCAST]: 'Id', [CDP]: 'Id',
  'AWS::IAM::Role': 'Name', 'AWS::Lambda::Function': 'Name', 'AWS::Lambda::Version': 'Arn',
  'AWS::ElasticLoadBalancingV2::LoadBalancer': 'Arn',
};
/** Fn::GetAtt で読める属性（タイプごと）。 */
const ATTRS: Record<string, readonly string[]> = {
  [DIST]: ['Id', 'DomainName'],
  [CACHE_POLICY]: ['Id'], [ORP]: ['Id'], [RHP]: ['Id'], [KEY_GROUP]: ['Id'], [PUBLIC_KEY]: ['Id'], [OAC]: ['Id'], [CDP]: ['Id'],
  [OAI]: ['Id', 'S3CanonicalUserId'],
  [FUNCTION]: ['FunctionARN', 'FunctionMetadata.FunctionARN', 'Stage'],
  [KVS]: ['Arn', 'Id'],
  [RTLOG]: ['Arn'],
  [VPC_ORIGIN]: ['Arn', 'Id'],
  [ANYCAST]: ['Id', 'AnycastIpList.Arn', 'AnycastIpList.Id'],
  'AWS::IAM::Role': ['Arn'], 'AWS::Lambda::Function': ['Arn'], 'AWS::Lambda::Version': ['Version'],
  'AWS::ElasticLoadBalancingV2::LoadBalancer': ['LoadBalancerArn', 'DNSName'],
};

/** 値の中の組み込み関数をトークンにする（擬似パラメータと、テンプレートのリソースへの参照）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (typeof v === 'string') return v.split(`:${TEMPLATE_ACCOUNT}:`).join(`:${ACCOUNT_TOKEN}:`);
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const typeOf = (id: unknown) => (typeof id === 'string' ? resources[id]?.Type : undefined);
  const att = (id: unknown, attr: string | undefined): string | undefined => {
    const t = typeOf(id);
    if (t === undefined) return undefined;
    const a = attr ?? REF_ATTR[t];
    if (a === undefined || (attr !== undefined && !(ATTRS[t] ?? []).includes(attr))) return undefined;
    return attToken(id as string, a);
  };
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const t = att(v.Ref, undefined);
    if (t) return t;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, ...rest] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    const t = att(id, rest.join('.'));
    if (t) return t;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    const s = v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, ...rest] = name.split('.');
      const t = att(id, rest.length ? rest.join('.') : undefined);
      if (t) return t;
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
    return s.split(`:${TEMPLATE_ACCOUNT}:`).join(`:${ACCOUNT_TOKEN}:`);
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

/** CloudFormation とサービスで名前が違う項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  DistributionConfig: { IPV6Enabled: 'IsIPV6Enabled' },
  Origin: { OriginCustomHeaders: 'CustomHeaders' },
  CustomOriginConfig: { OriginSSLProtocols: 'OriginSslProtocols' },
  VpcOriginEndpointConfig: { OriginSSLProtocols: 'OriginSslProtocols' },
  ViewerCertificate: { AcmCertificateArn: 'ACMCertificateArn', IamCertificateId: 'IAMCertificateId', SslSupportMethod: 'SSLSupportMethod' },
  GeoRestriction: { Locations: 'Items' },
  KinesisStreamConfig: { RoleArn: 'RoleARN', StreamArn: 'StreamARN' },
  ImportSource: { SourceArn: 'SourceARN' },
};

/** CloudFormation が API の必須項目に入れる既定値（構造体名 -> 項目 -> 値。レジストリスキーマの default）。 */
const DEFAULTS: Readonly<Record<string, Readonly<Record<string, unknown>>>> = {
  DistributionConfig: { Comment: '' },
  CustomOriginConfig: { HTTPPort: 80, HTTPSPort: 443 },
  S3OriginConfig: { OriginAccessIdentity: '' },
  ForwardedValues: { Cookies: { Forward: 'none' } },
  LoggingConfig: { Enabled: true, IncludeCookies: false, Prefix: '' },
};

/** CloudFormation にあって API に写せないレガシーの項目。 */
const LEGACY: Readonly<Record<string, readonly string[]>> = {
  DistributionConfig: ['CNAMEs', 'CustomOrigin', 'S3Origin'],
  ContinuousDeploymentPolicyConfig: ['Type', 'SingleHeaderPolicyConfig', 'SingleWeightPolicyConfig'],
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  // [() => Shape$, traits]（sensitive など）
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  // [<単純型>, { xmlName }]（リストの要素名つきの単純型）
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'number' && isObj(x[1])) return x[0];
  // [0, ns, name, traits, base]（トレイト付きの単純型）
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

const isStruct = (s: any): boolean => Array.isArray(s) && s[0] === 3;

/** キャッシュ動作の CachedMethods を AllowedMethods の中へ移す（CloudFormation は兄弟、API は入れ子）。 */
function nestCachedMethods(v: Record<string, any>, where: string): Record<string, any> {
  if (!('CachedMethods' in v)) return v;
  const { CachedMethods, ...rest } = v;
  if (!Array.isArray(rest.AllowedMethods)) throw new MapperError(`${where}: CachedMethods without an AllowedMethods list`);
  if (!Array.isArray(CachedMethods)) throw new MapperError(`${where}.CachedMethods: not a list`);
  return { ...rest, AllowedMethods: { Items: rest.AllowedMethods, CachedMethods } };
}

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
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
  if (isStruct(s)) {
    const name: string = s[2];
    const names: string[] = s[4];
    const types: any[] = s[5];
    // { Quantity, Items, ... } に素のリストが書かれていれば包む
    if (Array.isArray(v) && names.includes('Items')) {
      const wrapped: Record<string, unknown> = { Items: v };
      if (names.includes('Enabled') && names.includes('Quantity')) wrapped.Enabled = v.length > 0; // TrustedSigners / TrustedKeyGroups
      v = wrapped;
    }
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    let obj: Record<string, any> = v;
    for (const k of LEGACY[name] ?? []) if (k in obj) throw new MapperError(`${where}.${k}: legacy property is not mapped`);
    if (name === 'DefaultCacheBehavior' || name === 'CacheBehavior') obj = nestCachedMethods(obj, where);
    const renames = RENAMES[name] ?? {};
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(obj)) {
      const api = renames[k] ?? k;
      const i = names.indexOf(api);
      if (i < 0 || (renames[k] === undefined && Object.values(renames).includes(k))) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      if (api in out) throw new MapperError(`${where}: ${k} given twice`);
      out[api] = toShape(x, types[i], `${where}.${k}`);
    }
    for (const [k, d] of Object.entries(DEFAULTS[name] ?? {})) {
      if (!(k in out)) out[k] = toShape(clone(d), types[names.indexOf(k)], `${where}.${k}`);
    }
    // レガシーのキャッシュ動作（ForwardedValues）には CloudFormation が MinTTL の既定値 0 を入れる（API は必須。
    // 書かない pass テンプレート 52 本が本物でデプロイできている）。CachePolicyId の動作には足さない。
    if ((name === 'DefaultCacheBehavior' || name === 'CacheBehavior') && 'ForwardedValues' in out && !('MinTTL' in out)) out.MinTTL = 0;
    if (names.includes('Quantity') && names.includes('Items') && !('Quantity' in out)) {
      out.Quantity = Array.isArray(out.Items) ? out.Items.length : 0;
    }
    // 項目の順はモデルの順に（XML の要素順。正規化は canonicalJson がする）
    return Object.fromEntries(names.filter((n) => n in out).map((n) => [n, out[n]]));
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const shape = (n: string): any => {
  const s = (cfSdk as any)[`${n}$`];
  if (!s) throw new Error(`client-cloudfront has no ${n}$ schema`);
  return s;
};

// ---------------------------------------------------------------- template -> API input

export interface Step {
  /** 論理 ID。 */
  readonly id: string;
  readonly type: string;
  /** Create* に渡す入力（トークン入り）。 */
  readonly input: Record<string, unknown>;
  /** Function の AutoPublish。 */
  readonly publish?: boolean;
}
export interface CloudFrontApiInput { readonly steps: Step[] }

const str = (v: unknown, where: string): string => {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
};

/** CloudFormation のタグのリスト -> { Items: [{ Key, Value }] }。 */
function tags(v: unknown, where: string): Record<string, unknown> {
  return toShape(v, shape('Tags'), where) as Record<string, unknown>;
}

export function mapResource(id: string, res: any, resources: Record<string, any>): Step {
  const where = `${id}.Properties`;
  const type = String(res?.Type ?? '');
  const raw = res?.Properties ?? {};
  if (!isObj(raw)) throw new MapperError(`${where}: not an object`);
  const p = resolveValue(raw, resources, where) as Record<string, any>;
  const cfg = (key: string, sdkName: string, extra: Record<string, unknown> = {}) => {
    only(p, [key], where);
    if (p[key] === undefined) throw new MapperError(`${where}.${key}: missing`);
    return { ...(toShape(p[key], shape(sdkName), `${where}.${key}`) as Record<string, unknown>), ...extra };
  };
  switch (type) {
    case DIST: {
      only(p, ['DistributionConfig', 'Tags'], where);
      if (!isObj(p.DistributionConfig)) throw new MapperError(`${where}.DistributionConfig: not an object`);
      const dc = toShape({ ...p.DistributionConfig, CallerReference: CALLER_REF }, shape('DistributionConfig'), `${where}.DistributionConfig`);
      const input: Record<string, unknown> = { DistributionConfig: dc };
      if (p.Tags !== undefined) input.Tags = tags(p.Tags, `${where}.Tags`);
      return { id, type, input };
    }
    case CACHE_POLICY: return { id, type, input: { CachePolicyConfig: cfg('CachePolicyConfig', 'CachePolicyConfig') } };
    case ORP: return { id, type, input: { OriginRequestPolicyConfig: cfg('OriginRequestPolicyConfig', 'OriginRequestPolicyConfig') } };
    case RHP: return { id, type, input: { ResponseHeadersPolicyConfig: cfg('ResponseHeadersPolicyConfig', 'ResponseHeadersPolicyConfig') } };
    case OAC: return { id, type, input: { OriginAccessControlConfig: cfg('OriginAccessControlConfig', 'OriginAccessControlConfig') } };
    case KEY_GROUP: return { id, type, input: { KeyGroupConfig: cfg('KeyGroupConfig', 'KeyGroupConfig') } };
    case CDP: return { id, type, input: { ContinuousDeploymentPolicyConfig: cfg('ContinuousDeploymentPolicyConfig', 'ContinuousDeploymentPolicyConfig') } };
    case PUBLIC_KEY: {
      only(p, ['PublicKeyConfig'], where);
      if (!isObj(p.PublicKeyConfig)) throw new MapperError(`${where}.PublicKeyConfig: not an object`);
      // CallerReference は呼ぶたびに乱数（同じ値の再送は既存のキーを返すか PublicKeyAlreadyExists）
      return { id, type, input: { PublicKeyConfig: toShape({ ...p.PublicKeyConfig, CallerReference: CALLER_REF }, shape('PublicKeyConfig'), `${where}.PublicKeyConfig`) } };
    }
    case OAI: {
      only(p, ['CloudFrontOriginAccessIdentityConfig'], where);
      const c = p.CloudFrontOriginAccessIdentityConfig;
      if (!isObj(c)) throw new MapperError(`${where}.CloudFrontOriginAccessIdentityConfig: not an object`);
      return { id, type, input: { CloudFrontOriginAccessIdentityConfig: toShape({ ...c, CallerReference: CALLER_REF }, shape('CloudFrontOriginAccessIdentityConfig'), `${where}.CloudFrontOriginAccessIdentityConfig`) } };
    }
    case FUNCTION: {
      only(p, ['Name', 'FunctionCode', 'FunctionConfig', 'AutoPublish', 'Tags'], where);
      const input: Record<string, unknown> = {
        Name: str(p.Name, `${where}.Name`),
        FunctionConfig: toShape(p.FunctionConfig, shape('FunctionConfig'), `${where}.FunctionConfig`),
        FunctionCode: str(p.FunctionCode, `${where}.FunctionCode`),
      };
      if (p.Tags !== undefined) input.Tags = tags(p.Tags, `${where}.Tags`);
      const publish = p.AutoPublish === undefined ? false : toShape(p.AutoPublish, 2, `${where}.AutoPublish`) as boolean;
      return { id, type, input, publish };
    }
    case KVS: return { id, type, input: toShape(p, shape('CreateKeyValueStoreRequest'), where) as Record<string, unknown> };
    case RTLOG: return { id, type, input: toShape(p, shape('CreateRealtimeLogConfigRequest'), where) as Record<string, unknown> };
    case ANYCAST: return { id, type, input: toShape(p, shape('CreateAnycastIpListRequest'), where) as Record<string, unknown> };
    case VPC_ORIGIN: {
      only(p, ['VpcOriginEndpointConfig', 'Tags'], where);
      const input: Record<string, unknown> = { VpcOriginEndpointConfig: toShape(p.VpcOriginEndpointConfig, shape('VpcOriginEndpointConfig'), `${where}.VpcOriginEndpointConfig`) };
      if (p.Tags !== undefined) input.Tags = tags(p.Tags, `${where}.Tags`);
      return { id, type, input };
    }
    default:
      throw new MapperError(`${id}: resource type ${type} is not in the CloudFront family`);
  }
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

/** 参照の順（参照される側が先、同じ順位は論理 ID 順）。循環は MapperError。 */
function order(steps: Step[]): Step[] {
  const byId = new Map(steps.map((s) => [s.id, s]));
  const deps = (s: Step) => [...new Set([...JSON.stringify(s.input).matchAll(TOKEN_RE)].map((m) => m[1]))].filter((d) => byId.has(d) && d !== s.id);
  const out: Step[] = [];
  const state = new Map<string, 'visiting' | 'done'>();
  const visit = (s: Step) => {
    if (state.get(s.id) === 'done') return;
    if (state.get(s.id) === 'visiting') throw new MapperError(`reference cycle through ${s.id}`);
    state.set(s.id, 'visiting');
    for (const d of deps(s).sort()) visit(byId.get(d)!);
    state.set(s.id, 'done');
    out.push(s);
  };
  for (const s of [...steps].sort((a, b) => a.id.localeCompare(b.id))) visit(s);
  return out;
}

export function toApiInput(template: any): CloudFrontApiInput {
  const resources: Record<string, any> = template?.Resources ?? {};
  if (!isObj(resources)) throw new MapperError('Resources: not an object');
  const steps: Step[] = [];
  for (const [id, res] of Object.entries(resources)) {
    if (!isObj(res)) throw new MapperError(`${id}: not an object`);
    only(res, TOP_FIELDS, id);
    if (res.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const type = String(res.Type ?? '');
    if (STAND_IN_TYPES.has(type)) continue;
    steps.push(mapResource(id, res, resources));
  }
  if (!steps.length) throw new MapperError('no CloudFront resource');
  return { steps: order(steps) };
}

// ---------------------------------------------------------------- names

/** 呼ぶたびに英数字を乱数に替える名前の場所（Create の入力の中のパス）。 */
const NAME_PATHS: Record<string, readonly string[][]> = {
  [CACHE_POLICY]: [['CachePolicyConfig', 'Name']],
  [ORP]: [['OriginRequestPolicyConfig', 'Name']],
  [RHP]: [['ResponseHeadersPolicyConfig', 'Name']],
  [OAC]: [['OriginAccessControlConfig', 'Name']],
  [KEY_GROUP]: [['KeyGroupConfig', 'Name']],
  [PUBLIC_KEY]: [['PublicKeyConfig', 'Name']],
  [FUNCTION]: [['Name']],
  [KVS]: [['Name']],
  [RTLOG]: [['Name']],
  [ANYCAST]: [['Name']],
  [VPC_ORIGIN]: [['VpcOriginEndpointConfig', 'Name']],
};

const ALNUM = 'abcdefghijklmnopqrstuvwxyz0123456789';
/** 英数字だけを乱数に替える（大文字は大文字、数字は数字のまま）。長さとほかの文字は残す。 */
export function scrambleName(name: string): string {
  const bytes = randomBytes(name.length);
  return [...name].map((c, i) => {
    if (/[a-z]/.test(c)) return ALNUM[bytes[i] % 26];
    if (/[A-Z]/.test(c)) return ALNUM[bytes[i] % 26].toUpperCase();
    if (/[0-9]/.test(c)) return String(bytes[i] % 10);
    return c;
  }).join('');
}

function withNames(steps: Step[]): Step[] {
  const map = new Map<string, string>();
  return steps.map((s) => {
    const input = clone(s.input);
    for (const path of NAME_PATHS[s.type] ?? []) {
      const parent = path.slice(0, -1).reduce((o: any, k) => (isObj(o) ? o[k] : undefined), input);
      const k = path[path.length - 1];
      if (!isObj(parent) || typeof parent[k] !== 'string') continue;
      if (!map.has(parent[k])) map.set(parent[k], scrambleName(parent[k]));
      parent[k] = map.get(parent[k]);
    }
    return { ...s, input };
  });
}

export function replaceTokens<T>(v: T, atts: Record<string, string>, account: string): T {
  const s = JSON.stringify(v)
    .split(ACCOUNT_TOKEN).join(account)
    .split(CALLER_REF).join(`cdkpf-${randomBytes(8).toString('hex')}`)
    .replace(TOKEN_RE, (m, id: string, attr: string) => {
      const x = atts[`${id}.${attr}`];
      if (x === undefined) throw new MapperError(`unresolved ${m}`);
      return x;
    });
  return JSON.parse(s);
}

/** 作らないリソース（足場）の属性の値。形だけ合わせる（エミュレータの CloudFront は引かない）。 */
function standInAtts(resources: Record<string, any>, account: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [id, r] of Object.entries<any>(resources)) {
    const name = `cdkpf-${id.toLowerCase()}`;
    switch (r?.Type) {
      case 'AWS::IAM::Role':
        out[`${id}.Name`] = name;
        out[`${id}.Arn`] = `arn:aws:iam::${account}:role/${name}`;
        break;
      case 'AWS::Lambda::Function':
        out[`${id}.Name`] = name;
        out[`${id}.Arn`] = `arn:aws:lambda:${REGION}:${account}:function:${name}`;
        break;
      case 'AWS::Lambda::Version':
        out[`${id}.Arn`] = `arn:aws:lambda:${REGION}:${account}:function:${name}:1`;
        out[`${id}.Version`] = '1';
        break;
      case 'AWS::ElasticLoadBalancingV2::LoadBalancer':
        out[`${id}.Arn`] = `arn:aws:elasticloadbalancing:${REGION}:${account}:loadbalancer/app/${name}/0123456789abcdef`;
        out[`${id}.LoadBalancerArn`] = out[`${id}.Arn`];
        out[`${id}.DNSName`] = `${name}-123456789.${REGION}.elb.amazonaws.com`;
        break;
      default:
    }
  }
  return out;
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, CloudFrontClient>();
function cf(conn: EmulatorConnection): CloudFrontClient {
  let c = clientCache.get(conn);
  if (!c) {
    c = new CloudFrontClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const EMULATOR_ACCOUNT = '000000000000';

/** 作ったもの（消すための情報）。 */
interface Made { step: Step; id: string; name?: string }

/** Items を持つ { Quantity, Items } の比較用の見方: 往復で順が変わってよいリスト（集合の意味のもの）は並べ替える。 */
const SET_LISTS = new Set(['AllowedMethods', 'CachedMethods', 'OriginSslProtocols', 'Aliases', 'StatusCodes', 'Headers',
  'Cookies', 'QueryStrings', 'WhitelistedNames', 'QueryStringCacheKeys', 'Fields', 'AccessControlAllowMethods',
  'AccessControlAllowHeaders', 'AccessControlAllowOrigins', 'AccessControlExposeHeaders', 'Items']);
export function roundTripView(v: unknown, key = ''): unknown {
  if (Array.isArray(v)) {
    const xs = v.map((x) => roundTripView(x));
    return SET_LISTS.has(key) && xs.every((x) => typeof x === 'string' || typeof x === 'number') ? [...xs].sort() : xs;
  }
  if (isObj(v)) {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (k === 'CallerReference') continue; // 送るたびに乱数
      out[k] = roundTripView(x, k);
    }
    return out;
  }
  return v;
}

async function create(c: CloudFrontClient, step: Step, input: Record<string, any>): Promise<{ made: Made; atts: Record<string, string> }> {
  const id = step.id;
  switch (step.type) {
    case DIST: {
      const r: any = input.Tags !== undefined
        ? await c.send(new CreateDistributionWithTagsCommand({ DistributionConfigWithTags: { DistributionConfig: input.DistributionConfig, Tags: input.Tags } } as any))
        : await c.send(new CreateDistributionCommand({ DistributionConfig: input.DistributionConfig } as any));
      const d = r.Distribution;
      return { made: { step, id: d.Id }, atts: { [`${id}.Id`]: d.Id, [`${id}.DomainName`]: d.DomainName } };
    }
    case CACHE_POLICY: {
      const r: any = await c.send(new CreateCachePolicyCommand(input as any));
      return { made: { step, id: r.CachePolicy.Id }, atts: { [`${id}.Id`]: r.CachePolicy.Id } };
    }
    case ORP: {
      const r: any = await c.send(new CreateOriginRequestPolicyCommand(input as any));
      return { made: { step, id: r.OriginRequestPolicy.Id }, atts: { [`${id}.Id`]: r.OriginRequestPolicy.Id } };
    }
    case RHP: {
      const r: any = await c.send(new CreateResponseHeadersPolicyCommand(input as any));
      return { made: { step, id: r.ResponseHeadersPolicy.Id }, atts: { [`${id}.Id`]: r.ResponseHeadersPolicy.Id } };
    }
    case OAC: {
      const r: any = await c.send(new CreateOriginAccessControlCommand(input as any));
      return { made: { step, id: r.OriginAccessControl.Id }, atts: { [`${id}.Id`]: r.OriginAccessControl.Id } };
    }
    case OAI: {
      const r: any = await c.send(new CreateCloudFrontOriginAccessIdentityCommand(input as any));
      const o = r.CloudFrontOriginAccessIdentity;
      return { made: { step, id: o.Id }, atts: { [`${id}.Id`]: o.Id, [`${id}.S3CanonicalUserId`]: o.S3CanonicalUserId } };
    }
    case PUBLIC_KEY: {
      const r: any = await c.send(new CreatePublicKeyCommand(input as any));
      return { made: { step, id: r.PublicKey.Id }, atts: { [`${id}.Id`]: r.PublicKey.Id } };
    }
    case KEY_GROUP: {
      const r: any = await c.send(new CreateKeyGroupCommand(input as any));
      return { made: { step, id: r.KeyGroup.Id }, atts: { [`${id}.Id`]: r.KeyGroup.Id } };
    }
    case CDP: {
      const r: any = await c.send(new CreateContinuousDeploymentPolicyCommand(input as any));
      return { made: { step, id: r.ContinuousDeploymentPolicy.Id }, atts: { [`${id}.Id`]: r.ContinuousDeploymentPolicy.Id } };
    }
    case FUNCTION: {
      const r: any = await c.send(new CreateFunctionCommand({ ...input, FunctionCode: Buffer.from(String(input.FunctionCode), 'utf8') } as any));
      const s = r.FunctionSummary;
      let stage = 'DEVELOPMENT';
      if (step.publish) {
        await c.send(new PublishFunctionCommand({ Name: input.Name, IfMatch: r.ETag }));
        stage = 'LIVE';
      }
      const arn = s.FunctionMetadata.FunctionARN;
      return {
        made: { step, id: input.Name, name: input.Name },
        atts: { [`${id}.FunctionARN`]: arn, [`${id}.FunctionMetadata.FunctionARN`]: arn, [`${id}.Stage`]: stage },
      };
    }
    case KVS: {
      const r: any = await c.send(new CreateKeyValueStoreCommand(input as any));
      const k = r.KeyValueStore;
      return { made: { step, id: k.Name, name: k.Name }, atts: { [`${id}.Name`]: k.Name, [`${id}.Arn`]: k.ARN, [`${id}.Id`]: k.Id } };
    }
    case RTLOG: {
      const r: any = await c.send(new CreateRealtimeLogConfigCommand(input as any));
      const k = r.RealtimeLogConfig;
      return { made: { step, id: k.Name, name: k.Name }, atts: { [`${id}.Arn`]: k.ARN } };
    }
    case ANYCAST: {
      const r: any = await c.send(new CreateAnycastIpListCommand(input as any));
      const k = r.AnycastIpList;
      return { made: { step, id: k.Id }, atts: { [`${id}.Id`]: k.Id, [`${id}.AnycastIpList.Id`]: k.Id, [`${id}.AnycastIpList.Arn`]: k.Arn } };
    }
    case VPC_ORIGIN: {
      const r: any = await c.send(new CreateVpcOriginCommand(input as any));
      const k = r.VpcOrigin;
      return { made: { step, id: k.Id }, atts: { [`${id}.Id`]: k.Id, [`${id}.Arn`]: k.Arn } };
    }
    default:
      throw new MapperError(`no create call for ${step.type}`);
  }
}

/** 読み戻し: 送った入力と比べる形（Create の入力と同じ形）で返す。 */
async function readBack(c: CloudFrontClient, m: Made): Promise<Record<string, unknown>> {
  const id = m.id;
  switch (m.step.type) {
    case DIST: return { DistributionConfig: ((await c.send(new GetDistributionConfigCommand({ Id: id }))) as any).DistributionConfig };
    case CACHE_POLICY: return { CachePolicyConfig: ((await c.send(new GetCachePolicyConfigCommand({ Id: id }))) as any).CachePolicyConfig };
    case ORP: return { OriginRequestPolicyConfig: ((await c.send(new GetOriginRequestPolicyConfigCommand({ Id: id }))) as any).OriginRequestPolicyConfig };
    case RHP: return { ResponseHeadersPolicyConfig: ((await c.send(new GetResponseHeadersPolicyConfigCommand({ Id: id }))) as any).ResponseHeadersPolicyConfig };
    case OAC: return { OriginAccessControlConfig: ((await c.send(new GetOriginAccessControlConfigCommand({ Id: id }))) as any).OriginAccessControlConfig };
    case OAI: return { CloudFrontOriginAccessIdentityConfig: ((await c.send(new GetCloudFrontOriginAccessIdentityConfigCommand({ Id: id }))) as any).CloudFrontOriginAccessIdentityConfig };
    case PUBLIC_KEY: return { PublicKeyConfig: ((await c.send(new GetPublicKeyConfigCommand({ Id: id }))) as any).PublicKeyConfig };
    case KEY_GROUP: return { KeyGroupConfig: ((await c.send(new GetKeyGroupConfigCommand({ Id: id }))) as any).KeyGroupConfig };
    case CDP: return { ContinuousDeploymentPolicyConfig: ((await c.send(new GetContinuousDeploymentPolicyConfigCommand({ Id: id }))) as any).ContinuousDeploymentPolicyConfig };
    case FUNCTION: {
      const d: any = await c.send(new DescribeFunctionCommand({ Name: id }));
      const g: any = await c.send(new GetFunctionCommand({ Name: id }));
      const code = g.FunctionCode ? Buffer.from(g.FunctionCode).toString('utf8') : undefined;
      return { Name: d.FunctionSummary.Name, FunctionConfig: d.FunctionSummary.FunctionConfig, FunctionCode: code };
    }
    case KVS: {
      const k: any = (await c.send(new DescribeKeyValueStoreCommand({ Name: id }))).KeyValueStore;
      return { Name: k.Name, Comment: k.Comment };
    }
    case RTLOG: {
      const k: any = (await c.send(new GetRealtimeLogConfigCommand({ Name: id }))).RealtimeLogConfig;
      return { Name: k.Name, SamplingRate: k.SamplingRate, Fields: k.Fields, EndPoints: k.EndPoints };
    }
    case ANYCAST: {
      const k: any = (await c.send(new GetAnycastIpListCommand({ Id: id }))).AnycastIpList;
      return { Name: k.Name, IpCount: k.IpCount, IpAddressType: k.IpAddressType };
    }
    case VPC_ORIGIN: return { VpcOriginEndpointConfig: ((await c.send(new GetVpcOriginCommand({ Id: id }))) as any).VpcOrigin.VpcOriginEndpointConfig };
    default: return {};
  }
}

/** 往復で比べない項目（読み戻しに無いもの）。 */
function comparable(step: Step, input: Record<string, any>): Record<string, unknown> {
  const v = clone(input);
  delete v.Tags;
  if (step.type === KVS) delete v.ImportSource;
  if (step.type === ANYCAST) delete v.IpamCidrConfigs;
  return v;
}

async function remove(c: CloudFrontClient, m: Made): Promise<void> {
  const id = m.id;
  const retry = async (f: () => Promise<unknown>, tries = 10) => {
    for (let i = 0; ; i++) {
      try { await f(); return; } catch (e) {
        const se = serviceError(e);
        if (i >= tries || !se || !/NotDisabled|InUse|PreconditionFailed|Conflict|CannotDelete|NotReady/i.test(se.code)) throw e;
        await sleep(500);
      }
    }
  };
  switch (m.step.type) {
    case DIST: {
      const got: any = await c.send(new GetDistributionConfigCommand({ Id: id }));
      if (got.DistributionConfig?.Enabled) {
        await c.send(new UpdateDistributionCommand({ Id: id, IfMatch: got.ETag, DistributionConfig: { ...got.DistributionConfig, Enabled: false } }));
      }
      await retry(async () => {
        const g: any = await c.send(new GetDistributionConfigCommand({ Id: id }));
        await c.send(new DeleteDistributionCommand({ Id: id, IfMatch: g.ETag }));
      }, 40);
      return;
    }
    case CACHE_POLICY: return retry(async () => c.send(new DeleteCachePolicyCommand({ Id: id, IfMatch: ((await c.send(new GetCachePolicyConfigCommand({ Id: id }))) as any).ETag })));
    case ORP: return retry(async () => c.send(new DeleteOriginRequestPolicyCommand({ Id: id, IfMatch: ((await c.send(new GetOriginRequestPolicyConfigCommand({ Id: id }))) as any).ETag })));
    case RHP: return retry(async () => c.send(new DeleteResponseHeadersPolicyCommand({ Id: id, IfMatch: ((await c.send(new GetResponseHeadersPolicyConfigCommand({ Id: id }))) as any).ETag })));
    case OAC: return retry(async () => c.send(new DeleteOriginAccessControlCommand({ Id: id, IfMatch: ((await c.send(new GetOriginAccessControlConfigCommand({ Id: id }))) as any).ETag })));
    case OAI: return retry(async () => c.send(new DeleteCloudFrontOriginAccessIdentityCommand({ Id: id, IfMatch: ((await c.send(new GetCloudFrontOriginAccessIdentityConfigCommand({ Id: id }))) as any).ETag })));
    case PUBLIC_KEY: return retry(async () => c.send(new DeletePublicKeyCommand({ Id: id, IfMatch: ((await c.send(new GetPublicKeyConfigCommand({ Id: id }))) as any).ETag })));
    case KEY_GROUP: return retry(async () => c.send(new DeleteKeyGroupCommand({ Id: id, IfMatch: ((await c.send(new GetKeyGroupConfigCommand({ Id: id }))) as any).ETag })));
    case CDP: return retry(async () => c.send(new DeleteContinuousDeploymentPolicyCommand({ Id: id, IfMatch: ((await c.send(new GetContinuousDeploymentPolicyConfigCommand({ Id: id }))) as any).ETag })));
    case FUNCTION: return retry(async () => c.send(new DeleteFunctionCommand({ Name: id, IfMatch: ((await c.send(new DescribeFunctionCommand({ Name: id }))) as any).ETag })));
    case KVS: return retry(async () => c.send(new DeleteKeyValueStoreCommand({ Name: id, IfMatch: ((await c.send(new DescribeKeyValueStoreCommand({ Name: id }))) as any).ETag })));
    case RTLOG: return retry(async () => c.send(new DeleteRealtimeLogConfigCommand({ Name: id })));
    case ANYCAST: return retry(async () => c.send(new DeleteAnycastIpListCommand({ Id: id, IfMatch: ((await c.send(new GetAnycastIpListCommand({ Id: id }))) as any).ETag })));
    case VPC_ORIGIN: return retry(async () => c.send(new DeleteVpcOriginCommand({ Id: id, IfMatch: ((await c.send(new GetVpcOriginCommand({ Id: id }))) as any).ETag })), 40);
    default:
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: CloudFrontApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = cf(conn);
  const account = EMULATOR_ACCOUNT;
  const atts: Record<string, string> = standInAtts(template.Resources ?? {}, account);
  const made: Made[] = [];
  const sent: { step: Step; input: Record<string, any> }[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  try {
    for (const step of withNames(api.steps)) {
      let input: Record<string, any>;
      try {
        input = replaceTokens(step.input, atts, account);
      } catch (e) {
        return fail('tokens', e);
      }
      try {
        const r = await create(c, step, input);
        made.push(r.made);
        Object.assign(atts, r.atts);
        sent.push({ step, input });
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`create ${step.id}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${step.id}: ${se.message}` };
      }
    }
    const mismatches: string[] = [];
    for (const [i, m] of made.entries()) {
      let got: Record<string, unknown>;
      try {
        got = await readBack(c, m);
      } catch (e) {
        return fail(`get ${m.step.id}`, e);
      }
      const want = comparable(sent[i].step, sent[i].input);
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(want)), canonicalJson(roundTripView(got))).map((x) => `${m.step.id}.${x}`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const m of [...made].reverse()) await remove(c, m).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- mutants

type Path = (string | number)[];
type Gen = Iterable<readonly [string, any]>;

/** 組み込み関数（Ref / Fn::*）の中は揺らさない。 */
const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

function leaves(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 9 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 9) return [];
  const here: [Path, unknown][] = at.length ? [[at, v]] : [];
  if (intrinsic(v)) return here;
  if (Array.isArray(v)) return [...here, ...v.flatMap((x, i) => nodes(x, [...at, i], depth + 1))];
  if (isObj(v)) return [...here, ...Object.entries(v).flatMap(([k, x]) => nodes(x, [...at, k], depth + 1))];
  return here;
}

const getAt = (v: any, at: Path): any => at.reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), v);

function setAt(base: any, at: Path, value: unknown): any {
  const w = clone(base);
  let o: any = w;
  for (let i = 0; i < at.length - 1; i++) {
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
    o = o[at[i]];
  }
  o[at[at.length - 1]] = clone(value);
  return w;
}

function deleteAt(base: any, at: Path): any {
  const w = clone(base);
  const parent = getAt(w, at.slice(0, -1));
  const k = at[at.length - 1];
  if (Array.isArray(parent) && typeof k === 'number') parent.splice(k, 1);
  else if (isObj(parent)) delete parent[k as string];
  return w;
}

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  ViewerProtocolPolicy: ['allow-all', 'https-only', 'redirect-to-https', 'HTTPS-ONLY'],
  OriginProtocolPolicy: ['http-only', 'https-only', 'match-viewer', 'HTTP-ONLY'],
  PriceClass: ['PriceClass_100', 'PriceClass_200', 'PriceClass_All', 'None', 'priceclass_all'],
  HttpVersion: ['http1.1', 'http2', 'http3', 'http2and3', 'HTTP2', 'http1.0'],
  EventType: ['viewer-request', 'viewer-response', 'origin-request', 'origin-response', 'VIEWER-REQUEST'],
  RestrictionType: ['none', 'whitelist', 'blacklist', 'allowlist'],
  HeaderBehavior: ['none', 'whitelist', 'allViewer', 'allViewerAndWhitelistCloudFront', 'allExcept', 'all'],
  CookieBehavior: ['none', 'whitelist', 'allExcept', 'all', 'allViewer'],
  QueryStringBehavior: ['none', 'whitelist', 'allExcept', 'all', 'allViewer'],
  Forward: ['none', 'whitelist', 'all', 'allExcept'],
  SslSupportMethod: ['sni-only', 'vip', 'static-ip', 'SNI-ONLY'],
  MinimumProtocolVersion: ['SSLv3', 'TLSv1', 'TLSv1_2016', 'TLSv1.1_2016', 'TLSv1.2_2018', 'TLSv1.2_2019', 'TLSv1.2_2021', 'TLSv1.3_2025', 'TLSv1.2'],
  Runtime: ['cloudfront-js-1.0', 'cloudfront-js-2.0', 'cloudfront-js-3.0', 'nodejs20.x'],
  FrameOption: ['DENY', 'SAMEORIGIN', 'deny'],
  ReferrerPolicy: ['no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url', 'none'],
  StreamType: ['Kinesis', 'kinesis', 'Firehose'],
  SigningBehavior: ['always', 'never', 'no-override', 'ALWAYS'],
  SigningProtocol: ['sigv4', 'sigv2', 'SIGV4'],
  OriginAccessControlOriginType: ['s3', 'mediastore', 'mediapackagev2', 'lambda', 'S3', 'ec2'],
  ConnectionMode: ['direct', 'tenant-only', 'shared'],
  IpAddressType: ['ipv4', 'ipv6', 'dualstack', 'IPV4'],
  SourceType: ['S3', 's3', 'DynamoDB'],
  OriginShieldRegion: ['us-east-1', 'us-east-2', 'eu-west-1', 'ap-northeast-1', 'us-west-1', 'ca-central-1', 'af-south-1', 'us-gov-west-1', 'US-EAST-1'],
};
const TYPE_ENUMS: Record<string, unknown[]> = {
  TrafficConfig: ['SingleWeight', 'SingleHeader', 'singleweight', 'Weighted'],
};
const METHOD_SETS: string[][] = [['GET', 'HEAD'], ['GET', 'HEAD', 'OPTIONS'], ['GET', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'POST', 'DELETE'],
  ['GET'], ['HEAD'], ['GET', 'OPTIONS'], ['GET', 'HEAD', 'POST'], ['POST'], ['GET', 'HEAD', 'GET'], ['get', 'head'], []];
const HTTP_CODES = [200, 399, 400, 403, 404, 405, 414, 416, 499, 500, 501, 502, 503, 504, 599, 600];

function numberSamples(v: number): number[] {
  const out = [v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1];
  if (!Number.isInteger(v)) out.push(v - 0.01, v + 0.01);
  return [...new Set(out)].filter((x) => x !== v);
}

/** 変異はリソースの Properties の中だけ（Resources.<id>.Properties.<...>）。 */
const propPaths = (resources: any): [string, any][] =>
  Object.entries<any>(resources).filter(([, r]) => CF_TYPES.includes(r?.Type) && isObj(r.Properties)).map(([id, r]) => [id, r.Properties]);

function* gOmission(rs: any): Gen {
  for (const [id, p] of propPaths(rs)) for (const [at] of nodes(p)) yield ['omission', deleteAt(rs, [id, 'Properties', ...at])];
}

function* gValues(rs: any): Gen {
  for (const [id, p] of propPaths(rs)) {
    for (const [at0, v] of leaves(p)) {
      const at = [id, 'Properties', ...at0];
      const key = [...at0].reverse().find((k) => typeof k === 'string') as string | undefined;
      if (key === undefined) continue;
      if (typeof v === 'boolean') yield ['boolean', setAt(rs, at, !v)];
      if (typeof v === 'number') for (const n of numberSamples(v)) yield ['number', setAt(rs, at, n)];
      if (typeof v === 'string' && /^\d+$/.test(v)) for (const n of numberSamples(Number(v))) yield ['number', setAt(rs, at, String(n))];
      const parentKey = [...at0.slice(0, -1)].reverse().find((k) => typeof k === 'string') as string | undefined;
      const enums = key === 'Type' && parentKey ? TYPE_ENUMS[parentKey] : ENUMS[key];
      if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(rs, at, e)];
      if (key === 'ErrorCode' || key === 'ResponseCode') for (const c of HTTP_CODES) yield ['http-code', setAt(rs, at, c)];
      if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(rs, at, '')];
    }
  }
}

function* gDuplicates(rs: any): Gen {
  for (const [id, p] of propPaths(rs)) {
    for (const [at, v] of nodes(p)) {
      if (!Array.isArray(v) || !v.length) continue;
      yield ['duplication', setAt(rs, [id, 'Properties', ...at], [...v, v[0]])];
    }
  }
}

/** キャッシュ動作の AllowedMethods / CachedMethods の組。 */
function* gMethods(rs: any): Gen {
  for (const [id, p] of propPaths(rs)) {
    for (const [at, v] of nodes(p)) {
      const k = at[at.length - 1];
      if (!(k === 'DefaultCacheBehavior' || typeof k === 'number') || !isObj(v) || !('TargetOriginId' in v)) continue;
      for (const a of METHOD_SETS) {
        for (const c of [undefined, ['GET', 'HEAD'], ['GET', 'HEAD', 'OPTIONS'], ['GET'], ['POST']]) {
          const b = clone(v);
          b.AllowedMethods = clone(a);
          if (c === undefined) delete b.CachedMethods; else b.CachedMethods = clone(c);
          yield ['methods', setAt(rs, [id, 'Properties', ...at], b)];
        }
      }
    }
  }
}

/** fail テンプレートとの差を 1 か所ずつ pass に持ち込む。 */
function* gFromFail(rs: any, fail: any): Gen {
  for (const [id, p] of propPaths(fail)) {
    if (!isObj(rs[id]) || rs[id].Type !== fail[id].Type) continue;
    for (const [at, v] of leaves(p)) {
      const full = [id, 'Properties', ...at];
      if (JSON.stringify(getAt(rs, full)) !== JSON.stringify(v)) yield ['fail-diff', setAt(rs, full, v)];
    }
  }
  for (const [id, p] of propPaths(rs)) {
    if (!isObj(fail[id])) continue;
    for (const [at] of nodes(p)) if (getAt(fail, [id, 'Properties', ...at]) === undefined) yield ['fail-diff', deleteAt(rs, [id, 'Properties', ...at])];
  }
}

const NAMES = ['a'.repeat(64), 'a'.repeat(65), 'a'.repeat(128), 'a'.repeat(129), 'a b', 'a.b', 'a_b-C9', '-a', ''];

/** 名前の文字種と長さ。 */
function* gNames(rs: any): Gen {
  for (const [id, r] of Object.entries<any>(rs)) {
    for (const path of NAME_PATHS[r?.Type] ?? []) {
      // Create の入力のパス = Properties のパス（Function / KVS / RealtimeLogConfig / AnycastIpList は直下）
      const at = [id, 'Properties', ...path];
      if (getAt(rs, at) === undefined) continue;
      for (const n of NAMES) yield ['name', setAt(rs, at, n)];
    }
  }
}

const GENERIC = [gOmission, gValues, gDuplicates, gMethods, gNames];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const withResources = (template: any, rs: any) => ({ ...clone(template), Resources: rs });

export const cloudfront: ApiFamily = {
  name: 'cloudfront',
  resourceTypes: CF_TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-cloudfront-')).sort(),
  translationLoss: {},
  notApplicable: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const rs = clone(pass.Resources ?? {});
    for (const [kind, r] of gFromFail(rs, fail.Resources ?? {})) yield [kind, withResources(pass, r)];
    for (const g of GENERIC) for (const [kind, r] of g(rs)) yield [kind, withResources(pass, r)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const rs = template.Resources ?? {};
    for (const [id, p] of propPaths(rs)) {
      for (const [at] of nodes(p)) yield [`remove ${id}.${at.join('.')}`, withResources(template, deleteAt(rs, [id, 'Properties', ...at]))];
    }
  },
  focus: (template) => {
    const out: Record<string, unknown> = {};
    for (const [id, p] of propPaths(template?.Resources ?? {})) out[id] = p;
    return out;
  },
};
