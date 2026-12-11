/**
 * emulator-sweep の VPC Lattice ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの VPC Lattice リソースを API で作る:
 *   AWS::VpcLattice::ServiceNetwork                    -> CreateServiceNetwork、GetServiceNetwork で往復
 *   AWS::VpcLattice::Service                           -> CreateService、GetService
 *   AWS::VpcLattice::TargetGroup                       -> CreateTargetGroup（+ Targets を RegisterTargets）、GetTargetGroup / ListTargets
 *   AWS::VpcLattice::Listener                          -> CreateListener、GetListener
 *   AWS::VpcLattice::Rule                              -> CreateRule、GetRule
 *   AWS::VpcLattice::ServiceNetworkServiceAssociation  -> CreateServiceNetworkServiceAssociation、Get...
 *   AWS::VpcLattice::ServiceNetworkVpcAssociation      -> CreateServiceNetworkVpcAssociation、Get...
 *   AWS::VpcLattice::ServiceNetworkResourceAssociation -> CreateServiceNetworkResourceAssociation、Get...
 *   AWS::VpcLattice::ResourceGateway                   -> CreateResourceGateway、GetResourceGateway
 *   AWS::VpcLattice::ResourceConfiguration             -> CreateResourceConfiguration、GetResourceConfiguration
 *   AWS::VpcLattice::AuthPolicy                        -> PutAuthPolicy、GetAuthPolicy
 *   AWS::VpcLattice::ResourcePolicy                    -> PutResourcePolicy、GetResourcePolicy
 *   AWS::VpcLattice::AccessLogSubscription             -> CreateAccessLogSubscription、GetAccessLogSubscription
 *   AWS::VpcLattice::DomainVerification                -> StartDomainVerification（1.0.1111 は NotImplemented: inconclusive）
 * 参照の順（Ref / GetAtt / Fn::Sub / DependsOn）に作り、*_IN_PROGRESS が終わるまで待つ（CREATE_FAILED は拒否）。
 * 片付けは逆順で、関連付けやゲートウェイは消え切るまで待つ（待たないと次の変異体が名前や関連付けの重複で落ちる）。
 *
 * 名前: 書かれた名前は先頭 3 文字と記号を残して英数字を呼び出しごとに振り直す（長さと文字種は保つので名前の書式の
 * 検査はそのまま効き、同じ名前は同じ名前に写るので重複の検査も効く）。書かれていなければ CloudFormation と同じく生成する。
 *
 * 前提リソース: AWS::S3::Bucket だけはエミュレータの S3 に作る（CreateAccessLogSubscription は送り先のバケットを
 * 引く: `AccessLogSubscription destination ... cannot be found.`、2026-12-11 に実測）。EC2（VPC / サブネット /
 * セキュリティグループ / VPCCidrBlock）・Lambda 関数・IAM ロール・ELBv2・RDS インスタンスは作らずに、形だけ正しい
 * ID / ARN で代える（スタンドイン）。エミュレータ 1.0.1111 は VPC・サブネット・セキュリティグループ・Lambda・ALB・
 * RDS の在処を見ない（2026-12-11 に実測: どれも存在しない値で Create* / RegisterTargets が通った）。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-vpc-lattice の Create*Request$ / Put*Request$）をたどって写す。CloudFormation の
 * 名前の先頭を小文字にしたものが API の名前で、違うのは RENAMES（レジストリスキーマと SDK のモデルを機械的に突き合わせて
 * 見つけたもの、2026-12-11）と、写し方が違う 4 つ: Tags（Key/Value のリスト -> マップ）、ResourceConfigurationDefinition の
 * IpResource / ArnResource（文字列 -> { ipAddress } / { arn }）、ポリシー（オブジェクト -> JSON 文字列）、TargetGroup の
 * Targets（RegisterTargets の別呼び出し）。Service / ServiceNetworkServiceAssociation の DnsEntry（中身は読み取り専用）と
 * ResourceConfigurationAuthType（作成の API 入力に無い）は MapperError。
 *
 * 参照: Ref / Fn::GetAtt / Fn::Sub / Fn::Join。AWS::AccountId はエミュレータのアカウント（000000000000）。
 */
import { createHash, randomBytes } from 'crypto';
import { Readable } from 'stream';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateBucketCommand, DeleteBucketCommand, S3Client } from '@aws-sdk/client-s3';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as vlSdk from '@aws-sdk/client-vpc-lattice';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateAccessLogSubscriptionCommand, CreateListenerCommand, CreateResourceConfigurationCommand, CreateResourceGatewayCommand,
  CreateRuleCommand, CreateServiceCommand, CreateServiceNetworkCommand, CreateServiceNetworkResourceAssociationCommand,
  CreateServiceNetworkServiceAssociationCommand, CreateServiceNetworkVpcAssociationCommand, CreateTargetGroupCommand,
  DeleteAccessLogSubscriptionCommand, DeleteAuthPolicyCommand, DeleteDomainVerificationCommand, DeleteListenerCommand,
  DeleteResourceConfigurationCommand, DeleteResourceGatewayCommand, DeleteResourcePolicyCommand, DeleteRuleCommand,
  DeleteServiceCommand, DeleteServiceNetworkCommand, DeleteServiceNetworkResourceAssociationCommand,
  DeleteServiceNetworkServiceAssociationCommand, DeleteServiceNetworkVpcAssociationCommand, DeleteTargetGroupCommand,
  DeregisterTargetsCommand, GetAccessLogSubscriptionCommand, GetAuthPolicyCommand, GetListenerCommand,
  GetResourceConfigurationCommand, GetResourceGatewayCommand, GetResourcePolicyCommand, GetRuleCommand, GetServiceCommand,
  GetServiceNetworkCommand, GetServiceNetworkResourceAssociationCommand, GetServiceNetworkServiceAssociationCommand,
  GetServiceNetworkVpcAssociationCommand, GetTargetGroupCommand, ListTargetsCommand, PutAuthPolicyCommand,
  PutResourcePolicyCommand, RegisterTargetsCommand, StartDomainVerificationCommand, VPCLatticeClient,
} from '@aws-sdk/client-vpc-lattice';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::VpcLattice::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

export type Kind = 'sn' | 'svc' | 'tg' | 'listener' | 'rule' | 'snsa' | 'rgw' | 'rc' | 'snva' | 'snra' | 'auth' | 'rpolicy' | 'als' | 'dv';
/** 同じ深さのときに作る順。 */
const KINDS: readonly Kind[] = ['dv', 'sn', 'svc', 'tg', 'listener', 'rule', 'snsa', 'snva', 'rgw', 'rc', 'snra', 'auth', 'rpolicy', 'als'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}ServiceNetwork`]: 'sn',
  [`${NS}Service`]: 'svc',
  [`${NS}TargetGroup`]: 'tg',
  [`${NS}Listener`]: 'listener',
  [`${NS}Rule`]: 'rule',
  [`${NS}ServiceNetworkServiceAssociation`]: 'snsa',
  [`${NS}ServiceNetworkVpcAssociation`]: 'snva',
  [`${NS}ServiceNetworkResourceAssociation`]: 'snra',
  [`${NS}ResourceGateway`]: 'rgw',
  [`${NS}ResourceConfiguration`]: 'rc',
  [`${NS}AuthPolicy`]: 'auth',
  [`${NS}ResourcePolicy`]: 'rpolicy',
  [`${NS}AccessLogSubscription`]: 'als',
  [`${NS}DomainVerification`]: 'dv',
};
/** API で名前が必須の種類（CloudFormation は書かれていなければ生成する）。 */
const NAMED: ReadonlySet<Kind> = new Set(['sn', 'svc', 'tg', 'listener', 'rule', 'rgw', 'rc']);

const BUCKET = 'AWS::S3::Bucket';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const VPC_CIDR = 'AWS::EC2::VPCCidrBlock';
const FUNCTION = 'AWS::Lambda::Function';
const ROLE = 'AWS::IAM::Role';
const LB = 'AWS::ElasticLoadBalancingV2::LoadBalancer';
const LB_LISTENER = 'AWS::ElasticLoadBalancingV2::Listener';
const DB = 'AWS::RDS::DBInstance';
const STAND_IN_TYPES = new Set([VPC, SUBNET, SG, VPC_CIDR, FUNCTION, ROLE, LB, LB_LISTENER, DB]);

export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
export const idToken = (id: string) => `\${cdkpf:id:${id}}`;
/** CloudFormation が生成する名前の代わり（API 入力は決定的に、call で乱数に替える）。 */
export const genToken = (id: string) => `\${cdkpf:gen:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(arn|id|gen):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);
const lc = (id: string) => id.toLowerCase().replace(/[^a-z0-9]/g, '');

/** スタンドインの ID / ARN（論理 ID から決定的に）。エミュレータはどれも引かない（2026-12-11 に実測）。 */
export function standIn(type: string, id: string, attr?: string): string | undefined {
  const acct = EMULATOR_ACCOUNT;
  switch (type) {
    case VPC: return attr === undefined || attr === 'VpcId' ? `vpc-${hexOf(id, 17)}` : undefined;
    case SUBNET: return attr === undefined || attr === 'SubnetId' ? `subnet-${hexOf(id, 17)}` : undefined;
    case SG: return attr === undefined || attr === 'GroupId' ? `sg-${hexOf(id, 17)}` : undefined;
    case FUNCTION:
      if (attr === undefined) return `cdkpf-${lc(id)}`;
      return attr === 'Arn' ? `arn:aws:lambda:${REGION}:${acct}:function:cdkpf-${lc(id)}` : undefined;
    case ROLE:
      if (attr === undefined) return `cdkpf-${lc(id)}`;
      return attr === 'Arn' ? `arn:aws:iam::${acct}:role/cdkpf-${lc(id)}` : undefined;
    case LB:
      return attr === undefined || attr === 'LoadBalancerArn'
        ? `arn:aws:elasticloadbalancing:${REGION}:${acct}:loadbalancer/app/cdkpf-${lc(id)}/${hexOf(id, 16)}` : undefined;
    case LB_LISTENER:
      return attr === undefined || attr === 'ListenerArn'
        ? `arn:aws:elasticloadbalancing:${REGION}:${acct}:listener/app/cdkpf-${lc(id)}/${hexOf(id, 16)}/${hexOf(`${id}/l`, 16)}` : undefined;
    case DB:
      if (attr === undefined) return `cdkpf-${lc(id)}`;
      return attr === 'DBInstanceArn' ? `arn:aws:rds:${REGION}:${acct}:db:cdkpf-${lc(id)}` : undefined;
    default: return undefined;
  }
}

/** バケット名（論理 ID から決定的に、call で乱数を足す）。 */
export const bucketToken = (id: string) => `cdkpf-bucket-${lc(id)}-BKT`;

/** 値の中の組み込み関数を解決する（擬似パラメータ、スタンドイン、作るもの（Lattice / S3）のトークン）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const ref = (id: string, attr?: string): string | undefined => {
    const t = typeof id === 'string' ? resources[id]?.Type : undefined;
    if (t === undefined) return undefined;
    if (t === BUCKET) {
      if (attr === undefined) return bucketToken(id);
      return attr === 'Arn' ? `arn:aws:s3:::${bucketToken(id)}` : undefined;
    }
    const kind = KIND_OF[t];
    if (kind !== undefined) {
      if (attr === undefined) {
        // Ref: AuthPolicy は ResourceIdentifier、ResourcePolicy は ResourceArn、ほかは Arn（primaryIdentifier）
        if (kind === 'auth' || kind === 'rpolicy') return undefined;
        return arnToken(id);
      }
      if (attr === 'Arn') return arnToken(id);
      if (attr === 'Id') return idToken(id);
      return undefined;
    }
    return standIn(t, id, attr);
  };
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? ref(v.Ref) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? [ga.split('.')[0], ga.split('.').slice(1).join('.')] : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? ref(id, attr) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const i = name.indexOf('.');
      const r = i < 0 ? ref(name) : ref(name.slice(0, i), name.slice(i + 1));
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

/**
 * CloudFormation の名前の先頭を小文字にしても API の名前にならない項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。
 * レジストリスキーマ（aws-vpclattice-*）と SDK のモデルを機械的に突き合わせて見つけたもの（2026-12-11）。
 * SharingConfig の `enabled` は CloudFormation でも小文字。
 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  CreateResourceConfigurationRequest: {
    ResourceConfigurationType: 'type',
    ProtocolType: 'protocol',
    ResourceGatewayId: 'resourceGatewayIdentifier',
    ResourceConfigurationGroupId: 'resourceConfigurationGroupIdentifier',
    AllowAssociationToSharableServiceNetwork: 'allowAssociationToShareableServiceNetwork',
    DomainVerificationId: 'domainVerificationIdentifier',
  },
  CreateServiceNetworkResourceAssociationRequest: {
    ResourceConfigurationId: 'resourceConfigurationIdentifier',
    ServiceNetworkId: 'serviceNetworkIdentifier',
  },
  SharingConfig: { enabled: 'enabled' },
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  // 特性つきのメンバー（httpLabel など）: [型, 特性]
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'number') return x[0];
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** CloudFormation の Tags（Key/Value のリスト）を API のマップに。 */
function tagsToMap(v: unknown, where: string): Record<string, string> {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list of tags`);
  const out: Record<string, string> = {};
  v.forEach((t, i) => {
    if (!isObj(t) || typeof t.Key !== 'string' || Object.keys(t).some((k) => k !== 'Key' && k !== 'Value')) throw new MapperError(`${where}[${i}]: malformed tag`);
    out[t.Key] = String(t.Value ?? '');
  });
  return out;
}

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) {
      if (where.endsWith('.Tags')) return tagsToMap(v, where);
      throw new MapperError(`${where}: unsupported map`);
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
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const renames = RENAMES[s[2]] ?? {};
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const api = renames[k] ?? (/^[A-Z]/.test(k) ? k[0].toLowerCase() + k.slice(1) : undefined);
      const i = api === undefined ? -1 : names.indexOf(api);
      if (i < 0 || (renames[k] === undefined && Object.values(renames).includes(api!))) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      if (api! in out) throw new MapperError(`${where}: ${k} given twice`);
      out[api!] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) {
    if (where.endsWith('.Tags')) return tagsToMap(v, where);
    throw new MapperError(`${where}: unsupported map`);
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA: Readonly<Record<Kind, any>> = {
  sn: (vlSdk as any)['CreateServiceNetworkRequest$'],
  svc: (vlSdk as any)['CreateServiceRequest$'],
  tg: (vlSdk as any)['CreateTargetGroupRequest$'],
  listener: (vlSdk as any)['CreateListenerRequest$'],
  rule: (vlSdk as any)['CreateRuleRequest$'],
  snsa: (vlSdk as any)['CreateServiceNetworkServiceAssociationRequest$'],
  snva: (vlSdk as any)['CreateServiceNetworkVpcAssociationRequest$'],
  snra: (vlSdk as any)['CreateServiceNetworkResourceAssociationRequest$'],
  rgw: (vlSdk as any)['CreateResourceGatewayRequest$'],
  rc: (vlSdk as any)['CreateResourceConfigurationRequest$'],
  auth: (vlSdk as any)['PutAuthPolicyRequest$'],
  rpolicy: (vlSdk as any)['PutResourcePolicyRequest$'],
  als: (vlSdk as any)['CreateAccessLogSubscriptionRequest$'],
  dv: (vlSdk as any)['StartDomainVerificationRequest$'],
};
const TARGET_SCHEMA = (vlSdk as any)['Target$'];

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly input: Record<string, unknown>;
  /** TargetGroup の Targets（RegisterTargets）。 */
  readonly targets?: Record<string, unknown>[];
  /** 先に作るもの（参照と DependsOn）。 */
  readonly deps: string[];
}

export interface LatticeApiInput {
  /** エミュレータの S3 に作るバケット（論理 ID）。 */
  readonly buckets: string[];
  /** 作る順。 */
  readonly calls: ResourceCall[];
}

const policyJson = (v: unknown, where: string): string => {
  if (typeof v === 'string') return v;
  if (!isObj(v)) throw new MapperError(`${where}: not a policy document`);
  return JSON.stringify(v);
};

/** 値の中のトークンが指す論理 ID。 */
function tokenRefs(v: unknown): string[] {
  const out = new Set<string>();
  for (const m of JSON.stringify(v).matchAll(TOKEN_RE)) if (m[1] !== 'gen') out.add(m[2]);
  return [...out];
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p0 = props === undefined ? {} : props;
  if (!isObj(p0)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const p = resolveValue(p0, resources, where) as Record<string, any>;
  let targets: Record<string, unknown>[] | undefined;
  if (kind === 'tg' && 'Targets' in p) {
    if (!Array.isArray(p.Targets)) throw new MapperError(`${where}.Targets: not a list`);
    targets = p.Targets.map((t: unknown, i: number) => toShape(t, TARGET_SCHEMA, `${where}.Targets[${i}]`) as Record<string, unknown>);
    delete p.Targets;
  }
  if ((kind === 'auth' || kind === 'rpolicy') && 'Policy' in p) p.Policy = policyJson(p.Policy, `${where}.Policy`);
  if (kind === 'rc' && isObj(p.ResourceConfigurationDefinition)) {
    const d = { ...p.ResourceConfigurationDefinition };
    if ('IpResource' in d) d.IpResource = { IpAddress: d.IpResource };
    if ('ArnResource' in d) d.ArnResource = { Arn: d.ArnResource };
    p.ResourceConfigurationDefinition = d;
  }
  const input = toShape(p, SCHEMA[kind], where) as Record<string, unknown>;
  // 名前は API では必須。CloudFormation は書かれていなければ生成する
  if (NAMED.has(kind) && input.name === undefined) input.name = genToken(logicalId);
  return { logicalId, kind, input, ...(targets ? { targets } : {}), deps: tokenRefs([input, targets ?? []]) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

export function toApiInput(template: any): LatticeApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const calls: ResourceCall[] = [];
  const buckets: string[] = [];
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const type = String(r.Type);
    if (STAND_IN_TYPES.has(type)) continue;
    if (type === BUCKET) {
      if (r.Properties !== undefined && (!isObj(r.Properties) || Object.keys(r.Properties).length)) throw new MapperError(`unhandled fields in ${id}.Properties: ${Object.keys(r.Properties ?? {}).join(', ')}`);
      buckets.push(id);
      continue;
    }
    const c = mapResource(type, r.Properties, id, resources);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...c.deps, ...dependsOn.filter((d: unknown) => typeof d === 'string' && KIND_OF[resources[d]?.Type] !== undefined)])];
    calls.push({ ...c, deps });
  }
  if (!calls.length) throw new MapperError('no AWS::VpcLattice resource');
  return { buckets, calls: topoSort(calls) };
}

/** 参照の順（同じ深さなら種類の順、論理 ID 順）。循環は MapperError。 */
function topoSort(calls: ResourceCall[]): ResourceCall[] {
  const byId = new Map(calls.map((c) => [c.logicalId, c]));
  const out: ResourceCall[] = [];
  const done = new Set<string>();
  const pending = [...calls].sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  while (pending.length) {
    const i = pending.findIndex((c) => c.deps.every((d) => done.has(d) || !byId.has(d)));
    if (i < 0) throw new MapperError(`circular references among ${pending.map((c) => c.logicalId).join(', ')}`);
    const [c] = pending.splice(i, 1);
    out.push(c);
    done.add(c.logicalId);
  }
  return out;
}

/** 書かれた名前を振り直す: 先頭 3 文字と英数字以外は残し、英数字を文字種ごとに乱数で（同じ名前は同じ名前に）。 */
export function rerandomizeName(name: string, seed: string): string {
  const h = createHash('sha256').update(`${seed}/${name}`).digest();
  let out = name.slice(0, 3);
  for (let i = 3; i < name.length; i++) {
    const ch = name[i];
    const b = h[i % h.length] ^ (i >> 5);
    if (/[a-z]/.test(ch)) out += String.fromCharCode(97 + (b % 26));
    else if (/[A-Z]/.test(ch)) out += String.fromCharCode(65 + (b % 26));
    else if (/[0-9]/.test(ch)) out += String(b % 10);
    else out += ch;
  }
  return out;
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, arns: Record<string, string>, ids: Record<string, string>, gen: Record<string, string>, buckets: Record<string, string>): T {
  let s = JSON.stringify(v).replace(TOKEN_RE, (m, k: string, id: string) => {
    const x = k === 'arn' ? arns[id] : k === 'id' ? ids[id] : gen[id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  for (const [k, x] of Object.entries(buckets)) s = s.split(k).join(x);
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly vl: VPCLatticeClient; readonly s3: S3Client }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const vl = new VPCLatticeClient(clientConfig(conn));
    localOnly(vl, host);
    epochTimestampsAsStrings(vl);
    const s3 = new S3Client({ ...clientConfig(conn), forcePathStyle: true });
    localOnly(s3, host);
    c = { vl, s3 };
    clientCache.set(conn, c);
  }
  return c;
}

/**
 * エミュレータ 1.0.1111 は GetResourceGateway などの createdAt / lastUpdatedAt を秒の数値で返し（AWS は RFC 3339 の文字列）、
 * SDK v3 は `RFC-3339 date-times must be expressed as strings` で読めない（2026-12-11 に実測）。往復比較は時刻を見ないので、
 * 応答の本文を読む前に、キーが `At` で終わる数値を ISO 文字列に直す。
 */
function epochTimestampsAsStrings(client: { middlewareStack: { add: (mw: any, opts: any) => void } }): void {
  client.middlewareStack.add((next: any) => async (args: any) => {
    const res = await next(args);
    const body = res?.response?.body;
    if (body === undefined || body === null || typeof body.on !== 'function') return res;
    const chunks: Buffer[] = [];
    for await (const ch of body) chunks.push(Buffer.from(ch));
    let text = Buffer.concat(chunks).toString('utf8');
    text = text.replace(/"([A-Za-z]*At)":(\d+(?:\.\d+)?)/g, (_m, k: string, n: string) => `"${k}":"${new Date(Number(n) * 1000).toISOString()}"`);
    res.response.body = Readable.from([Buffer.from(text, 'utf8')]);
    return res;
  }, { step: 'deserialize', name: 'cdkpfEpochTimestamps', priority: 'low' });
}

const IDENTIFIER_KEYS = /Identifiers?$|^resourceArn$|^clientToken$|^tags$/;

/** 往復比較用: 識別子（Get は id / ARN の別の項目で返す）・タグ・空のリストは比較しない。ポリシーは JSON で比べる。 */
export function roundTripView(kind: Kind, input: Record<string, unknown>): Record<string, unknown> {
  const strip = (v: unknown, top: boolean): unknown => {
    if (Array.isArray(v)) return v.map((x) => strip(x, false));
    if (!isObj(v)) return v;
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (top && IDENTIFIER_KEYS.test(k)) continue;
      if (Array.isArray(x) && x.length === 0) continue;
      o[k] = strip(x, false);
    }
    return o;
  };
  const view = strip(input, true) as Record<string, unknown>;
  if ((kind === 'auth' || kind === 'rpolicy') && typeof view.policy === 'string') view.policy = JSON.parse(view.policy);
  // TargetGroup の config.vpcIdentifier は Get でも vpcIdentifier
  return view;
}

/** Get の答えを入力と同じ形に寄せる（ポリシーは JSON に）。 */
function normalizeGet(kind: Kind, got: any): any {
  const g = { ...(got ?? {}) };
  delete g.$metadata;
  if ((kind === 'auth' || kind === 'rpolicy') && typeof g.policy === 'string') {
    try { g.policy = JSON.parse(g.policy); } catch { /* そのまま比べる */ }
  }
  return g;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Created { readonly kind: Kind; readonly logicalId: string; readonly input: Record<string, unknown>; readonly id: string; readonly arn: string; targets?: Record<string, unknown>[] }

async function create(c: VPCLatticeClient, kind: Kind, input: any): Promise<{ id: string; arn: string }> {
  const pick = (r: any) => ({ id: String(r.id ?? ''), arn: String(r.arn ?? '') });
  switch (kind) {
    case 'sn': return pick(await c.send(new CreateServiceNetworkCommand(input)));
    case 'svc': return pick(await c.send(new CreateServiceCommand(input)));
    case 'tg': return pick(await c.send(new CreateTargetGroupCommand(input)));
    case 'listener': return pick(await c.send(new CreateListenerCommand(input)));
    case 'rule': return pick(await c.send(new CreateRuleCommand(input)));
    case 'snsa': return pick(await c.send(new CreateServiceNetworkServiceAssociationCommand(input)));
    case 'snva': return pick(await c.send(new CreateServiceNetworkVpcAssociationCommand(input)));
    case 'snra': return pick(await c.send(new CreateServiceNetworkResourceAssociationCommand(input)));
    case 'rgw': return pick(await c.send(new CreateResourceGatewayCommand(input)));
    case 'rc': return pick(await c.send(new CreateResourceConfigurationCommand(input)));
    case 'auth': await c.send(new PutAuthPolicyCommand(input)); return { id: input.resourceIdentifier, arn: input.resourceIdentifier };
    case 'rpolicy': await c.send(new PutResourcePolicyCommand(input)); return { id: input.resourceArn, arn: input.resourceArn };
    case 'als': return pick(await c.send(new CreateAccessLogSubscriptionCommand(input)));
    default: return pick(await c.send(new StartDomainVerificationCommand(input)));
  }
}

async function get(c: VPCLatticeClient, x: Created): Promise<any> {
  const i = x.id;
  const inp = x.input as any;
  switch (x.kind) {
    case 'sn': return c.send(new GetServiceNetworkCommand({ serviceNetworkIdentifier: i }));
    case 'svc': return c.send(new GetServiceCommand({ serviceIdentifier: i }));
    case 'tg': return c.send(new GetTargetGroupCommand({ targetGroupIdentifier: i }));
    case 'listener': return c.send(new GetListenerCommand({ serviceIdentifier: inp.serviceIdentifier, listenerIdentifier: i }));
    case 'rule': return c.send(new GetRuleCommand({ serviceIdentifier: inp.serviceIdentifier, listenerIdentifier: inp.listenerIdentifier, ruleIdentifier: i }));
    case 'snsa': return c.send(new GetServiceNetworkServiceAssociationCommand({ serviceNetworkServiceAssociationIdentifier: i }));
    case 'snva': return c.send(new GetServiceNetworkVpcAssociationCommand({ serviceNetworkVpcAssociationIdentifier: i }));
    case 'snra': return c.send(new GetServiceNetworkResourceAssociationCommand({ serviceNetworkResourceAssociationIdentifier: i }));
    case 'rgw': return c.send(new GetResourceGatewayCommand({ resourceGatewayIdentifier: i }));
    case 'rc': return c.send(new GetResourceConfigurationCommand({ resourceConfigurationIdentifier: i }));
    case 'auth': return c.send(new GetAuthPolicyCommand({ resourceIdentifier: i }));
    case 'rpolicy': return c.send(new GetResourcePolicyCommand({ resourceArn: i }));
    case 'als': return c.send(new GetAccessLogSubscriptionCommand({ accessLogSubscriptionIdentifier: i }));
    default: return {};
  }
}

async function remove(c: VPCLatticeClient, x: Created): Promise<void> {
  const i = x.id;
  const inp = x.input as any;
  switch (x.kind) {
    case 'sn': await c.send(new DeleteServiceNetworkCommand({ serviceNetworkIdentifier: i })); return;
    case 'svc': await c.send(new DeleteServiceCommand({ serviceIdentifier: i })); return;
    case 'tg':
      if (x.targets?.length) await c.send(new DeregisterTargetsCommand({ targetGroupIdentifier: i, targets: x.targets as any })).catch(() => undefined);
      await c.send(new DeleteTargetGroupCommand({ targetGroupIdentifier: i })); return;
    case 'listener': await c.send(new DeleteListenerCommand({ serviceIdentifier: inp.serviceIdentifier, listenerIdentifier: i })); return;
    case 'rule': await c.send(new DeleteRuleCommand({ serviceIdentifier: inp.serviceIdentifier, listenerIdentifier: inp.listenerIdentifier, ruleIdentifier: i })); return;
    case 'snsa': await c.send(new DeleteServiceNetworkServiceAssociationCommand({ serviceNetworkServiceAssociationIdentifier: i })); return;
    case 'snva': await c.send(new DeleteServiceNetworkVpcAssociationCommand({ serviceNetworkVpcAssociationIdentifier: i })); return;
    case 'snra': await c.send(new DeleteServiceNetworkResourceAssociationCommand({ serviceNetworkResourceAssociationIdentifier: i })); return;
    case 'rgw': await c.send(new DeleteResourceGatewayCommand({ resourceGatewayIdentifier: i })); return;
    case 'rc': await c.send(new DeleteResourceConfigurationCommand({ resourceConfigurationIdentifier: i })); return;
    case 'auth': await c.send(new DeleteAuthPolicyCommand({ resourceIdentifier: i })); return;
    case 'rpolicy': await c.send(new DeleteResourcePolicyCommand({ resourceArn: i })); return;
    case 'als': await c.send(new DeleteAccessLogSubscriptionCommand({ accessLogSubscriptionIdentifier: i })); return;
    default: await c.send(new DeleteDomainVerificationCommand({ domainVerificationIdentifier: i }));
  }
}

const WAITS: ReadonlySet<Kind> = new Set(['svc', 'snsa', 'snva', 'snra', 'rgw', 'rc']);

/** *_IN_PROGRESS が終わるまで待つ。終わった状態（ACTIVE / CREATE_FAILED ...）と最後の Get を返す。 */
async function waitSettled(c: VPCLatticeClient, x: Created): Promise<{ status: string; got: any }> {
  let got: any = {};
  for (let i = 0; i < 60; i++) {
    got = await get(c, x);
    const st = String(got.status ?? '');
    if (!/IN_PROGRESS$/.test(st)) return { status: st, got };
    await sleep(250);
  }
  return { status: String(got.status ?? ''), got };
}

/** 消して、消え切るまで待つ（関連付けやゲートウェイは DELETE_IN_PROGRESS を経る）。 */
async function removeAndWait(c: VPCLatticeClient, x: Created): Promise<void> {
  for (let attempt = 0; attempt < 20; attempt++) {
    try {
      await remove(c, x);
      break;
    } catch (e) {
      const se = serviceError(e);
      if (se?.code === 'ResourceNotFoundException') return;
      if (se?.code !== 'ConflictException' || attempt === 19) return;
      await sleep(250);
    }
  }
  if (!WAITS.has(x.kind)) return;
  for (let i = 0; i < 60; i++) {
    try {
      const g = await get(c, x);
      if (!/IN_PROGRESS$/.test(String(g.status ?? ''))) return;
    } catch {
      return;
    }
    await sleep(250);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: LatticeApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.vl;
  const cleanup: (() => Promise<unknown>)[] = [];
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
  const seed = randomBytes(8).toString('hex');
  const hex = seed.slice(0, 8);
  const arns: Record<string, string> = {};
  const ids: Record<string, string> = {};
  const gen: Record<string, string> = {};
  const buckets: Record<string, string> = {};
  for (const r of input.calls) gen[r.logicalId] = `cdkpf-${lc(r.logicalId).slice(0, 20)}-${hex}`;
  try {
    for (const b of input.buckets) {
      const name = `cdkpf-bucket-${lc(b).slice(0, 20)}-${hex}`;
      try {
        await cs.s3.send(new CreateBucketCommand({ Bucket: name }));
      } catch (e) {
        return fail(`bucket ${b}`, e);
      }
      buckets[bucketToken(b)] = name;
      cleanup.push(() => cs.s3.send(new DeleteBucketCommand({ Bucket: name })));
    }
    const created: Created[] = [];
    for (const r of input.calls) {
      let send: Record<string, unknown>;
      let targets: Record<string, unknown>[] | undefined;
      try {
        send = replaceTokens(r.input, arns, ids, gen, buckets);
        targets = r.targets ? replaceTokens(r.targets, arns, ids, gen, buckets) : undefined;
      } catch (e) {
        return fail('tokens', e);
      }
      if (typeof send.name === 'string' && !(r.input.name as string).startsWith('${cdkpf:gen:')) send.name = rerandomizeName(send.name, seed);
      let made: { id: string; arn: string };
      try {
        made = await create(c, r.kind, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      const x: Created = { kind: r.kind, logicalId: r.logicalId, input: send, ...made };
      cleanup.push(() => removeAndWait(c, x));
      arns[r.logicalId] = made.arn;
      ids[r.logicalId] = made.id;
      created.push(x);
      if (WAITS.has(r.kind)) {
        let st: { status: string; got: any };
        try {
          st = await waitSettled(c, x);
        } catch (e) {
          return fail(`wait ${r.logicalId}`, e);
        }
        if (/FAILED$/.test(st.status)) return { outcome: 'rejected', errorCode: st.status, errorMessage: String(st.got.failureMessage ?? st.got.failureReason ?? st.status) };
      }
      if (targets?.length) {
        let res: any;
        try {
          res = await c.send(new RegisterTargetsCommand({ targetGroupIdentifier: made.id, targets: targets as any }));
        } catch (e) {
          return reject(e, `register targets ${r.logicalId}`);
        }
        x.targets = targets;
        const bad = res.unsuccessful ?? [];
        if (bad.length) return { outcome: 'rejected', errorCode: String(bad[0].failureCode ?? 'RegisterTargetsUnsuccessful'), errorMessage: String(bad[0].failureMessage ?? JSON.stringify(bad[0])) };
      }
    }
    const mismatches: string[] = [];
    for (const x of created) {
      if (x.kind === 'dv') continue;
      let got: any;
      try {
        got = normalizeGet(x.kind, await get(c, x));
      } catch (e) {
        return fail('get', e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.kind, x.input)), canonicalJson(got), `${x.logicalId}.`));
      if (x.targets?.length) {
        try {
          const lt = await c.send(new ListTargetsCommand({ targetGroupIdentifier: x.id }));
          const have = new Set((lt.items ?? []).map((t) => `${t.id}:${t.port ?? ''}`));
          for (const t of x.targets) {
            const k = `${t.id}:${t.port ?? ''}`;
            if (![...have].some((h) => h === k || (t.port === undefined && h.startsWith(`${t.id}:`)))) mismatches.push(`${x.logicalId}.targets: ${k} missing in ListTargets`);
          }
        } catch (e) {
          return fail('list targets', e);
        }
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする Lattice リソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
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

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  AuthType: ['NONE', 'AWS_IAM', 'aws_iam'],
  ResourceConfigurationAuthType: ['NONE', 'AWS_IAM'],
  Type: ['INSTANCE', 'IP', 'LAMBDA', 'ALB', 'instance'],
  Protocol: ['HTTP', 'HTTPS', 'TCP', 'TLS_PASSTHROUGH', 'http'],
  ProtocolVersion: ['HTTP1', 'HTTP2', 'GRPC', 'http1'],
  IpAddressType: ['IPV4', 'IPV6', 'DUALSTACK', 'ipv4'],
  LambdaEventStructureVersion: ['V1', 'V2', 'v1'],
  ResourceConfigurationType: ['SINGLE', 'GROUP', 'CHILD', 'ARN', 'CIDR', 'single'],
  ProtocolType: ['TCP', 'TCP_UDP', 'tcp'],
  ResourceConfigDnsResolution: ['IN_VPC', 'PUBLIC', 'in_vpc'],
  PrivateDnsPreference: ['VERIFIED_DOMAINS_ONLY', 'ALL_DOMAINS', 'VERIFIED_DOMAINS_AND_SPECIFIED_DOMAINS', 'SPECIFIED_DOMAINS_ONLY', 'all_domains'],
  ServiceNetworkLogType: ['SERVICE', 'RESOURCE', 'service'],
  Method: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'CONNECT', 'TRACE', 'get'],
  HttpCode: ['200', '200-299', '200,301', '99', '600', '200-199'],
};
/** 数値の項目ごとの境界（ドキュメントの範囲の両側）。 */
const BOUNDS: Record<string, number[]> = {
  Port: [0, 1, 65535, 65536],
  Priority: [0, 1, 100, 101],
  StatusCode: [99, 100, 599, 600],
  Weight: [-1, 0, 1, 999, 1000],
  HealthCheckIntervalSeconds: [4, 5, 300, 301],
  HealthCheckTimeoutSeconds: [0, 1, 120, 121],
  HealthyThresholdCount: [1, 2, 10, 11],
  UnhealthyThresholdCount: [1, 2, 10, 11],
  IdleTimeoutSeconds: [0, 1, 3600, 3601],
  Ipv4AddressesPerEni: [0, 1, 62, 63],
};
/** 文字列の項目ごとの代表（書式・範囲の両側）。 */
const STRINGS: Record<string, string[]> = {
  CustomDomainName: ['example.com', 'Example.COM', 'a b.example.com', '*.example.com', 'ex_ample.com', 'éxample.com', `${'a'.repeat(63)}.com`, `${'a'.repeat(64)}.com`, `${'a.'.repeat(126)}a`],
  GroupDomain: ['example.com', '*.example.com', 'Example.COM', 'a b.com', 'éxample.com'],
  DomainName: ['example.com', 'Example.COM', 'a b.example.com', '*.example.com', 'éxample.com', 'ab', 'abc'],
  IpResource: ['10.0.0.1', '172.16.0.1', '192.168.0.1', '100.64.0.1', '8.8.8.8', '127.0.0.1', '169.254.1.1', '::1', 'fd00::1', '2600:1f18::1', '300.1.1.1', '10.0.0'],
  PortRanges: ['1', '0', '65535', '65536', '1-65535', '10-5', '5-5', '80-', 'a'],
  CidrRanges: ['10.0.0.0/8', '10.0.0.0/32', '10.0.0.0/33', '0.0.0.0/0', '8.8.8.0/24', 'fd00::/64', '10.0.0.1/24'],
  PrivateDnsSpecifiedDomains: ['example.com', '*.example.com', 'Example.COM', 'a b.com', 'éxample.com', 'example.com.'],
  Path: ['/', '/health', 'health', '', `/${'a'.repeat(2047)}`],
  Prefix: ['/', '/a', 'a', '', `/${'a'.repeat(199)}`, `/${'a'.repeat(200)}`],
  Exact: ['/', '/a', 'a', '', `/${'a'.repeat(199)}`, `/${'a'.repeat(200)}`],
  Contains: ['a', '', 'a'.repeat(200), 'a'.repeat(201)],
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
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number') for (const n of numberSamples(v, key)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v) && key !== 'PortRanges') for (const n of numberSamples(Number(v), key)) yield ['number', setAt(base, at, String(n))];
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const strs = STRINGS[key];
    if (strs) for (const e of strs) if (e !== v) yield ['format', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && !strs) yield ['empty-string', setAt(base, at, '')];
  }
}

/** 真偽値・列挙の項目を足す（書かれていない側）。親が在るときだけ。 */
const ADDS: [Path, unknown[]][] = [
  [['PrivateDnsEnabled'], [true, false]],
  [['SharingConfig', 'enabled'], [true, false]],
  [['Config', 'HealthCheck', 'Enabled'], [true, false]],
  [['AllowAssociationToSharableServiceNetwork'], [true, false]],
  [['AuthType'], ['AWS_IAM']],
  [['IpAddressType'], ['IPV4', 'IPV6', 'DUALSTACK']],
  [['Config', 'IpAddressType'], ['IPV4', 'IPV6']],
  [['Config', 'ProtocolVersion'], ['HTTP1', 'HTTP2', 'GRPC']],
  [['Config', 'LambdaEventStructureVersion'], ['V1', 'V2']],
  [['ResourceConfigDnsResolution'], ['IN_VPC', 'PUBLIC']],
  [['Ipv4AddressesPerEni'], [1, 16]],
  [['IdleTimeoutSeconds'], [60]],
  [['CustomDomainName'], ['example.com']],
];

function* gAdds(base: P): Gen {
  for (const [at, vals] of ADDS) {
    if (at.length > 1 && getAt(base, at.slice(0, -1)) === undefined) continue;
    if (getAt(base, at) !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, at, v)];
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

const NAMES = ['abc', 'ab', 'a'.repeat(40), 'a'.repeat(41), 'a'.repeat(63), 'a'.repeat(64), 'Abc', 'a--b', '-ab', 'ab-', 'a_b', 'a.b', 'sn-ab', 'svc-ab', 'tg-ab', 'rgw-ab', 'rcfg-ab', 'listener-ab', 'rule-ab', ''];

function* gNames(base: P): Gen {
  if (!('Name' in base)) return;
  for (const n of NAMES) yield ['name', { ...clone(base), Name: n }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames, gAdds];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const vpclattice: ApiFamily = {
  name: 'vpclattice',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-vpclattice-')).sort(),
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
      const base = clone(propsAt(pass, id));
      for (const g of GENERIC) for (const [kind, p] of g(base)) yield [kind, withProps(pass, id, p)];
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
