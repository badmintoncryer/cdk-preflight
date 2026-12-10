/**
 * emulator-sweep の EKS ファミリー（クラスター・ノードグループ・Fargate プロファイル・アクセスエントリ・アドオン・
 * Pod Identity の関連付け・OIDC の ID プロバイダ設定）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの EKS リソースを依存の順に API で作る:
 *   AWS::EKS::Cluster                 -> CreateCluster（ACTIVE まで待つ。FAILED は作成失敗と同じなので拒否と数える）、
 *                                        DescribeCluster で往復、DeleteCluster（消えるまで待つ）
 *   AWS::EKS::Nodegroup               -> CreateNodegroup（ACTIVE まで待つ。CREATE_FAILED は拒否）、DescribeNodegroup、DeleteNodegroup
 *   AWS::EKS::FargateProfile          -> CreateFargateProfile（同じく ACTIVE まで）、DescribeFargateProfile、DeleteFargateProfile
 *   AWS::EKS::AccessEntry             -> CreateAccessEntry + AccessPolicies 1 つにつき AssociateAccessPolicy、
 *                                        DescribeAccessEntry / ListAssociatedAccessPolicies、DeleteAccessEntry
 *   AWS::EKS::Addon                   -> CreateAddon（ACTIVE / DEGRADED まで。CREATE_FAILED は拒否）、DescribeAddon、DeleteAddon
 *   AWS::EKS::PodIdentityAssociation  -> CreatePodIdentityAssociation、DescribePodIdentityAssociation、DeletePodIdentityAssociation
 *   AWS::EKS::IdentityProviderConfig  -> AssociateIdentityProviderConfig（Type は oidc だけ。ACTIVE まで）、
 *                                        DescribeIdentityProviderConfig、DisassociateIdentityProviderConfig
 * 名前（Cluster の Name、NodegroupName、FargateProfileName、IdentityProviderConfigName）が無ければ CloudFormation と同じく生成する。
 * クラスター名はアカウントで一意なので、テンプレートが書いた名前も呼び出しごとに英数字だけを乱数に替える
 * （長さと記号は残すので、名前の形の検証はそのまま効く）。消したクラスターを待たずに次の変異体を流せる。
 *
 * EKS 以外のリソースは、エミュレータが在るかを見るものだけエミュレータの EC2 に作る（2026-12-10 に実測: CreateCluster は
 * 存在しないサブネットを `The request contains an invalid subnet Id` と断る）:
 *   AWS::EC2::VPC / Subnet / SecurityGroup / InternetGateway / VPCGatewayAttachment / RouteTable / Route /
 *   SubnetRouteTableAssociation / LaunchTemplate（LaunchTemplateData は @aws-sdk/client-ec2 の RequestLaunchTemplateData$ を
 *   たどって写す。`{{resolve:ssm:/aws/service/...}}` の公開パラメータはエミュレータの SSM で引く）。
 * IAM のロール（AssumeRolePolicyDocument と ManagedPolicyArns）とユーザーもエミュレータの IAM に作る（エミュレータの CreateAddon は
 *   サービスアカウントロールが在るかを見て、無ければ `The provided addonServiceAccountRoleArn is invalid.` と断る。実測）。
 *   名前は書かれていれば英数字を乱数に替え、無ければ `cdkpf-<論理 ID>-<乱数>`。アカウントが違う ARN にはエミュレータも
 *   `Cross-account pass role is not allowed.` と答える。
 * テンプレートのアカウント 123456789012（と ${AWS::AccountId}）はエミュレータのアカウント 000000000000 に読み替える。
 * それ以外のアカウント（999999999999 など）はそのまま送る。
 * テンプレートに無いクラスターを ClusterName のリテラルで名指ししている子リソースは、その名前（を乱数に替えたもの）で
 * 最小のクラスター（認証モード API_AND_CONFIG_MAP）を先に作る（アカウントの状態の代わり。無ければ ResourceNotFound になり、
 * ルールの検証にたどり着かない）。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-eks の Create*Request$ スキーマ）をたどって写す。CloudFormation の名前の
 * 先頭を小文字にしたものが API の名前で、違うものは CloudFormation のレジストリスキーマ（aws-eks-*）と SDK のモデルを
 * 機械的に突き合わせて見つけた（2026-12-10、client-eks 3.1188.0）:
 *   Cluster.Logging.ClusterLogging.EnabledTypes[{Type}]  -> logging.clusterLogging[{types, enabled: true}]
 *   AccessEntry.AccessPolicies[]                         -> AssociateAccessPolicy の呼び出し（1 つにつき 1 回）
 *   IdentityProviderConfig.IdentityProviderConfigName    -> oidc.identityProviderConfigName（Type は API の入力に無い）
 *   Key / Value のリスト（Tags、Selectors[].Labels、Oidc.RequiredClaims） -> API の map（キーが重なれば MapperError）
 *   CloudFormation にしか無い項目（更新・削除のふるまいだけを決める: CFN_ONLY）は作成の入力に無いので落とす。
 * それ以外でモデルに無い項目は MapperError。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as ec2 from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as eksSdk from '@aws-sdk/client-eks';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as iam from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AssociateAccessPolicyCommand, AssociateIdentityProviderConfigCommand, CreateAccessEntryCommand, CreateAddonCommand, CreateClusterCommand,
  CreateFargateProfileCommand, CreateNodegroupCommand, CreatePodIdentityAssociationCommand, DeleteAccessEntryCommand, DeleteAddonCommand,
  DeleteClusterCommand, DeleteFargateProfileCommand, DeleteNodegroupCommand, DeletePodIdentityAssociationCommand, DescribeAccessEntryCommand,
  DescribeAddonCommand, DescribeClusterCommand, DescribeFargateProfileCommand, DescribeIdentityProviderConfigCommand, DescribeNodegroupCommand,
  DescribePodIdentityAssociationCommand, DisassociateIdentityProviderConfigCommand, EKSClient, ListAssociatedAccessPoliciesCommand,
} from '@aws-sdk/client-eks';
// eslint-disable-next-line import/no-extraneous-dependencies
import { GetParameterCommand, SSMClient } from '@aws-sdk/client-ssm';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const CLUSTER = 'AWS::EKS::Cluster';
export const NODEGROUP = 'AWS::EKS::Nodegroup';
export const FARGATE = 'AWS::EKS::FargateProfile';
export const ACCESS_ENTRY = 'AWS::EKS::AccessEntry';
export const ADDON = 'AWS::EKS::Addon';
export const POD_IDENTITY = 'AWS::EKS::PodIdentityAssociation';
export const IDP = 'AWS::EKS::IdentityProviderConfig';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const IGW = 'AWS::EC2::InternetGateway';
const IGW_ATTACH = 'AWS::EC2::VPCGatewayAttachment';
const RTB = 'AWS::EC2::RouteTable';
const ROUTE = 'AWS::EC2::Route';
const RTB_ASSOC = 'AWS::EC2::SubnetRouteTableAssociation';
const LT = 'AWS::EC2::LaunchTemplate';
const ROLE = 'AWS::IAM::Role';
const USER = 'AWS::IAM::User';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const TEMPLATE_ACCOUNT = '123456789012';

/** 作る順（参照される側が先）。EC2 の前提リソース、クラスター、子リソースの順。 */
const ORDER: readonly string[] = [ROLE, USER, VPC, IGW, IGW_ATTACH, SUBNET, RTB, ROUTE, RTB_ASSOC, SG, LT, CLUSTER, NODEGROUP, FARGATE, ACCESS_ENTRY, ADDON, POD_IDENTITY, IDP];
const EKS_TYPES: readonly string[] = [CLUSTER, NODEGROUP, FARGATE, ACCESS_ENTRY, ADDON, POD_IDENTITY, IDP];
const EC2_TYPES: readonly string[] = [VPC, IGW, IGW_ATTACH, SUBNET, RTB, ROUTE, RTB_ASSOC, SG, LT];
const IAM_TYPES: readonly string[] = [ROLE, USER];
/** EKS の前に作る前提リソース（作れなければ inconclusive）。 */
const PREREQ_TYPES: readonly string[] = [...IAM_TYPES, ...EC2_TYPES];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- tokens

/**
 * 呼び出しのときにしか決まらない値（EC2 の ID、クラスター名、公開 SSM パラメータ）はトークンにしておく。
 * API 入力（重複排除・JSONL）はトークンのまま決定的で、call が実際の値に置き換える。
 */
export const TOKEN = {
  ref: (id: string) => `\${cdkpf:ref:${id}}`,
  att: (id: string, attr: string) => `\${cdkpf:att:${id}.${attr}}`,
  /** テンプレートが書いた（または CloudFormation が生成する）クラスター名と IAM の名前。呼び出しごとに英数字を乱数に替える。 */
  cluster: (name: string) => `\${cdkpf:cluster:${name}}`,
  /** CloudFormation が生成する名前（クラスター以外）。 */
  name: (id: string) => `cdkpf-${id}-NAME`,
  ssm: (p: string) => `\${cdkpf:ssm:${p}}`,
};
const TOKEN_RE = /\$\{cdkpf:(ref|att|cluster|ssm):([^}]+)\}/g;

/** EC2 の各タイプで Ref / GetAtt が返すもの（作った後に分かる値の名前）。 */
const EC2_ATTRS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['VpcId', 'CidrBlock', 'DefaultSecurityGroup'],
  [SUBNET]: ['SubnetId', 'VpcId', 'AvailabilityZone', 'AvailabilityZoneId', 'CidrBlock'],
  [SG]: ['GroupId', 'VpcId'],
  [IGW]: ['InternetGatewayId'],
  [RTB]: ['RouteTableId'],
  [LT]: ['LaunchTemplateId', 'LatestVersionNumber', 'DefaultVersionNumber'],
  [ROLE]: ['Arn', 'RoleId'],
  [USER]: ['Arn'],
};

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

type Resources = Record<string, any>;

/** CloudFormation がクラスターに生成する名前の代わり。 */
const generatedCluster = (id: string) => `cdkpf-${id}`;

/** テンプレートのクラスター（論理 ID）が API で名乗る名前のトークン。 */
function clusterNameToken(id: string, res: Resources): string {
  const n = res[id]?.Properties?.Name;
  if (n === undefined) return TOKEN.cluster(generatedCluster(id));
  if (typeof n !== 'string') throw new MapperError(`${id}.Properties.Name: not a string literal`);
  return TOKEN.cluster(n);
}

function refValue(id: string, res: Resources, where: string): string {
  const t = res[id]?.Type;
  if (t === CLUSTER) return clusterNameToken(id, res);
  if (t !== undefined && PREREQ_TYPES.includes(t)) return TOKEN.ref(id);
  throw new MapperError(`${where}: Ref to ${JSON.stringify(id)} cannot be resolved`);
}

function attValue(id: string, attr: string, res: Resources, where: string): string {
  const t = res[id]?.Type;
  if (t === CLUSTER && attr === 'Arn') return `arn:aws:eks:${REGION}:${EMULATOR_ACCOUNT}:cluster/${clusterNameToken(id, res)}`;
  if (t !== undefined && EC2_ATTRS[t]?.includes(attr)) return TOKEN.att(id, attr);
  throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} cannot be resolved`);
}

/** AWS が公開する SSM パラメータ（AMI など）だけを引く。ほかの動的参照はアカウントの状態なので写さない。 */
const PUBLIC_SSM = /^\{\{resolve:ssm:(\/aws\/service\/[^}:]+)\}\}$/;

/** 文字列のリテラル: テンプレートのアカウントをエミュレータのアカウントに読み替える。 */
function literal(v: string, where: string): string {
  const m = PUBLIC_SSM.exec(v);
  if (m) return TOKEN.ssm(m[1]);
  if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
  return v.startsWith('arn:') ? v.split(`:${TEMPLATE_ACCOUNT}:`).join(`:${EMULATOR_ACCOUNT}:`) : v;
}

/** 値の中の組み込み関数を解決する（擬似パラメータと、作るリソースのトークン）。 */
export function resolveValue(v: unknown, res: Resources, where: string): unknown {
  if (typeof v === 'string') return literal(v, where);
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, res, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref !== 'string') throw new MapperError(`${where}: malformed Ref`);
    if (PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    return refValue(v.Ref, res, where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    if (typeof id !== 'string' || typeof attr !== 'string') throw new MapperError(`${where}: malformed Fn::GetAtt`);
    return attValue(id, attr, res, where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return literal(v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      return attr === undefined ? refValue(id, res, where) : attValue(id, attr, res, where);
    }), where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], res, `${where}.Fn::Join`);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], res, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/**
 * CloudFormation にしか無い項目（SDK の構造体名 -> 項目）。どれも更新・削除のふるまいだけを決め、作成の API 入力には
 * 対応する項目が無い（CloudFormation のレジストリスキーマと SDK のモデルの突き合わせで見つけたもの、2026-12-10）。
 */
export const CFN_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateClusterRequest: ['Force', 'RollbackConfig'],
  CreateNodegroupRequest: ['ForceUpdateEnabled'],
  CreateAddonRequest: ['PreserveOnDelete'],
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  // [スキーマ, トレイト]（httpLabel などの付いた項目）
  if (Array.isArray(x) && x.length === 2 && (typeof x[0] === 'function' || typeof x[0] === 'number') && typeof x[1] === 'number') return deref(x[0]);
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** API の map。CloudFormation が Key / Value のリストで書くもの（Tags、Labels、RequiredClaims）はここで map にする。 */
function toMap(v: unknown, elem: any, where: string, naming: Naming): Record<string, unknown> {
  if (Array.isArray(v)) {
    const out: Record<string, unknown> = {};
    for (const [i, kv] of v.entries()) {
      const w = `${where}[${i}]`;
      if (!isObj(kv)) throw new MapperError(`${w}: not an object`);
      const extra = Object.keys(kv).filter((k) => k !== 'Key' && k !== 'Value');
      if (extra.length) throw new MapperError(`unhandled fields in ${w}: ${extra.sort().join(', ')}`);
      if (typeof kv.Key !== 'string') throw new MapperError(`${w}.Key: not a string`);
      if (kv.Key in out) throw new MapperError(`${w}.Key: ${kv.Key} given twice (the API map cannot hold it)`);
      out[kv.Key] = toShape(kv.Value, elem, `${w}.Value`, naming);
    }
    return out;
  }
  if (!isObj(v)) throw new MapperError(`${where}: not a map`);
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, elem, `${where}.${k}`, naming)]));
}

/** CloudFormation の名前 -> API の名前。EKS は先頭を小文字に、EC2 の起動テンプレートはそのまま。 */
type Naming = 'camel' | 'pascal';

/** CloudFormation の値（組み込み関数は解決済み）を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string, naming: Naming = 'camel'): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`, naming));
    }
    if (s & 128) return toMap(v, s & ~128, where, naming);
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
    const drop = CFN_ONLY[s[2]] ?? [];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (drop.includes(k)) continue;
      if (!/^[A-Z]/.test(k)) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      const api = naming === 'camel' ? k[0].toLowerCase() + k.slice(1) : k;
      const i = names.indexOf(api);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[api] = toShape(x, types[i], `${where}.${k}`, naming);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`, naming));
  }
  if (Array.isArray(s) && s[0] === 2) return toMap(v, s[5], where, naming);
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SDK = eksSdk as any;
const SCHEMA: Readonly<Record<string, any>> = {
  [CLUSTER]: SDK['CreateClusterRequest$'],
  [NODEGROUP]: SDK['CreateNodegroupRequest$'],
  [FARGATE]: SDK['CreateFargateProfileRequest$'],
  [ACCESS_ENTRY]: SDK['CreateAccessEntryRequest$'],
  [ADDON]: SDK['CreateAddonRequest$'],
  [POD_IDENTITY]: SDK['CreatePodIdentityAssociationRequest$'],
};
const ACCESS_POLICY = SDK['AssociateAccessPolicyRequest$'];
const OIDC = SDK['OidcIdentityProviderConfigRequest$'];
const LT_DATA = (ec2 as any)['RequestLaunchTemplateData$'];

// ---------------------------------------------------------------- mapper

/** 送る順の 1 手。 */
export interface Step {
  readonly id: string;
  readonly type: string;
  /** API の入力（トークン入り）。EC2 の前提リソースでは写した値。 */
  readonly input: Record<string, any>;
  /** AccessEntry の AccessPolicies -> AssociateAccessPolicy（clusterName / principalArn は entry から）。 */
  readonly accessPolicies?: Record<string, any>[];
}

export interface EksApiInput {
  readonly steps: Step[];
  /** テンプレートの外にあり、ClusterName のリテラルで名指しされているクラスター（トークン）。先に最小のものを作る。 */
  readonly accountClusters: string[];
}

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function strOf(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

function mapEc2(id: string, type: string, p: Record<string, any>, res: Resources): Record<string, any> {
  const w = `${id}.Properties`;
  const r = resolveValue(p, res, w) as Record<string, any>;
  switch (type) {
    case VPC:
      only(r, ['CidrBlock'], w);
      return { CidrBlock: strOf(r.CidrBlock, `${w}.CidrBlock`) };
    case SUBNET: {
      only(r, ['VpcId', 'CidrBlock', 'AvailabilityZone', 'AvailabilityZoneId', 'MapPublicIpOnLaunch'], w);
      const o: Record<string, any> = { VpcId: strOf(r.VpcId, `${w}.VpcId`), CidrBlock: strOf(r.CidrBlock, `${w}.CidrBlock`) };
      if (r.AvailabilityZone !== undefined) o.AvailabilityZone = strOf(r.AvailabilityZone, `${w}.AvailabilityZone`);
      if (r.AvailabilityZoneId !== undefined) o.AvailabilityZoneId = strOf(r.AvailabilityZoneId, `${w}.AvailabilityZoneId`);
      if (r.MapPublicIpOnLaunch !== undefined) o.MapPublicIpOnLaunch = toShape(r.MapPublicIpOnLaunch, 2, `${w}.MapPublicIpOnLaunch`);
      return o;
    }
    case SG: {
      only(r, ['GroupDescription', 'GroupName', 'VpcId'], w);
      return {
        Description: strOf(r.GroupDescription, `${w}.GroupDescription`),
        GroupName: r.GroupName === undefined ? TOKEN.name(id) : strOf(r.GroupName, `${w}.GroupName`),
        ...(r.VpcId === undefined ? {} : { VpcId: strOf(r.VpcId, `${w}.VpcId`) }),
      };
    }
    case IGW:
      only(r, [], w);
      return {};
    case IGW_ATTACH:
      only(r, ['VpcId', 'InternetGatewayId'], w);
      return { VpcId: strOf(r.VpcId, `${w}.VpcId`), InternetGatewayId: strOf(r.InternetGatewayId, `${w}.InternetGatewayId`) };
    case RTB:
      only(r, ['VpcId'], w);
      return { VpcId: strOf(r.VpcId, `${w}.VpcId`) };
    case ROUTE:
      only(r, ['RouteTableId', 'DestinationCidrBlock', 'GatewayId'], w);
      return {
        RouteTableId: strOf(r.RouteTableId, `${w}.RouteTableId`),
        DestinationCidrBlock: strOf(r.DestinationCidrBlock, `${w}.DestinationCidrBlock`),
        GatewayId: strOf(r.GatewayId, `${w}.GatewayId`),
      };
    case RTB_ASSOC:
      only(r, ['SubnetId', 'RouteTableId'], w);
      return { SubnetId: strOf(r.SubnetId, `${w}.SubnetId`), RouteTableId: strOf(r.RouteTableId, `${w}.RouteTableId`) };
    case ROLE: {
      only(r, ['AssumeRolePolicyDocument', 'ManagedPolicyArns', 'Path', 'RoleName', 'Description'], w);
      if (!isObj(r.AssumeRolePolicyDocument)) throw new MapperError(`${w}.AssumeRolePolicyDocument: not an object`);
      const o: Record<string, any> = {
        RoleName: r.RoleName === undefined ? TOKEN.name(id) : TOKEN.cluster(strOf(r.RoleName, `${w}.RoleName`)),
        AssumeRolePolicyDocument: JSON.stringify(r.AssumeRolePolicyDocument),
      };
      if (r.Path !== undefined) o.Path = strOf(r.Path, `${w}.Path`);
      if (r.Description !== undefined) o.Description = strOf(r.Description, `${w}.Description`);
      if (r.ManagedPolicyArns !== undefined) o.ManagedPolicyArns = toShape(r.ManagedPolicyArns, 64 | 0, `${w}.ManagedPolicyArns`);
      return o;
    }
    case USER: {
      only(r, ['UserName', 'Path'], w);
      const o: Record<string, any> = { UserName: r.UserName === undefined ? TOKEN.name(id) : TOKEN.cluster(strOf(r.UserName, `${w}.UserName`)) };
      if (r.Path !== undefined) o.Path = strOf(r.Path, `${w}.Path`);
      return o;
    }
    case LT: {
      only(r, ['LaunchTemplateName', 'LaunchTemplateData'], w);
      if (r.LaunchTemplateData === undefined) throw new MapperError(`${w}.LaunchTemplateData: missing`);
      return {
        LaunchTemplateName: r.LaunchTemplateName === undefined ? TOKEN.name(id) : strOf(r.LaunchTemplateName, `${w}.LaunchTemplateName`),
        LaunchTemplateData: toShape(r.LaunchTemplateData, LT_DATA, `${w}.LaunchTemplateData`, 'pascal'),
      };
    }
    default:
      throw new MapperError(`${id}: resource type ${type} is not mapped`);
  }
}

/** EKS リソース 1 つの API 入力（と、アクセスエントリならアクセスポリシーの関連付け）。 */
export function mapEks(id: string, type: string, props: unknown, res: Resources = {}): Step {
  const w = `${id}.Properties`;
  const p0 = props === undefined ? {} : props;
  if (!isObj(p0)) throw new MapperError(`${w}: not an object`);
  const p = resolveValue(p0, res, w) as Record<string, any>;
  if (type === CLUSTER) {
    const rest = clone(p);
    let logging: unknown;
    if (rest.Logging !== undefined) {
      const l = rest.Logging;
      if (!isObj(l)) throw new MapperError(`${w}.Logging: not an object`);
      only(l, ['ClusterLogging'], `${w}.Logging`);
      if (l.ClusterLogging !== undefined) {
        if (!isObj(l.ClusterLogging)) throw new MapperError(`${w}.Logging.ClusterLogging: not an object`);
        only(l.ClusterLogging, ['EnabledTypes'], `${w}.Logging.ClusterLogging`);
        const et = l.ClusterLogging.EnabledTypes ?? [];
        if (!Array.isArray(et)) throw new MapperError(`${w}.Logging.ClusterLogging.EnabledTypes: not a list`);
        const types = et.map((x: unknown, i: number) => {
          const wi = `${w}.Logging.ClusterLogging.EnabledTypes[${i}]`;
          if (!isObj(x)) throw new MapperError(`${wi}: not an object`);
          only(x, ['Type'], wi);
          return strOf(x.Type, `${wi}.Type`);
        });
        // 有効にする種類が無ければ何も送らない（API の既定はすべて無効）
        if (types.length) logging = { clusterLogging: [{ types, enabled: true }] };
      }
      delete rest.Logging;
    }
    const input = toShape(rest, SCHEMA[CLUSTER], w) as Record<string, any>;
    input.name = clusterNameToken(id, res);
    if (logging !== undefined) input.logging = logging;
    return { id, type, input };
  }
  if (type === IDP) {
    only(p, ['ClusterName', 'Type', 'IdentityProviderConfigName', 'Oidc', 'Tags'], w);
    if (p.Type !== 'oidc') throw new MapperError(`${w}.Type: only oidc is mapped, got ${JSON.stringify(p.Type)}`);
    if (!isObj(p.Oidc)) throw new MapperError(`${w}.Oidc: missing`);
    if ('IdentityProviderConfigName' in p.Oidc) throw new MapperError(`unhandled fields in ${w}.Oidc: IdentityProviderConfigName`);
    const oidc = toShape(p.Oidc, OIDC, `${w}.Oidc`) as Record<string, any>;
    oidc.identityProviderConfigName = p.IdentityProviderConfigName === undefined ? TOKEN.name(id) : strOf(p.IdentityProviderConfigName, `${w}.IdentityProviderConfigName`);
    const input: Record<string, any> = { clusterName: strOf(p.ClusterName, `${w}.ClusterName`), oidc };
    if (p.Tags !== undefined) input.tags = toMap(p.Tags, 0, `${w}.Tags`, 'camel');
    return { id, type, input };
  }
  if (type === ACCESS_ENTRY) {
    const rest = clone(p);
    const policies = rest.AccessPolicies;
    delete rest.AccessPolicies;
    const input = toShape(rest, SCHEMA[type], w) as Record<string, any>;
    let accessPolicies: Record<string, any>[] | undefined;
    if (policies !== undefined) {
      if (!Array.isArray(policies)) throw new MapperError(`${w}.AccessPolicies: not a list`);
      accessPolicies = policies.map((x: unknown, i: number) => {
        const wi = `${w}.AccessPolicies[${i}]`;
        if (!isObj(x)) throw new MapperError(`${wi}: not an object`);
        only(x, ['PolicyArn', 'AccessScope'], wi);
        return toShape(x, ACCESS_POLICY, wi) as Record<string, any>;
      });
    }
    return { id, type, input, ...(accessPolicies ? { accessPolicies } : {}) };
  }
  const schema = SCHEMA[type];
  if (schema === undefined) throw new MapperError(`${id}: resource type ${type} is not mapped`);
  const input = toShape(p, schema, w) as Record<string, any>;
  if (type === NODEGROUP && input.nodegroupName === undefined) input.nodegroupName = TOKEN.name(id);
  if (type === FARGATE && input.fargateProfileName === undefined) input.fargateProfileName = TOKEN.name(id);
  return { id, type, input };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

export function toApiInput(template: any): EksApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'], 'template');
  const res: Resources = template.Resources;
  const steps: Step[] = [];
  for (const id of Object.keys(res).sort()) {
    const r = res[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, TOP_FIELDS, id);
    const type = String(r.Type);
    if (EKS_TYPES.includes(type)) steps.push(mapEks(id, type, r.Properties, res));
    else if (PREREQ_TYPES.includes(type)) steps.push({ id, type, input: mapEc2(id, type, isObj(r.Properties) ? r.Properties : {}, res) });
    else throw new MapperError(`${id}: resource type ${type} is not mapped`);
  }
  if (!steps.some((s) => EKS_TYPES.includes(s.type))) throw new MapperError('no AWS::EKS resource');
  steps.sort((a, b) => ORDER.indexOf(a.type) - ORDER.indexOf(b.type) || a.id.localeCompare(b.id));
  // 子リソースがリテラルの ClusterName で名指しする、テンプレートの外のクラスター（アカウントの状態）
  const ours = new Set(steps.filter((s) => s.type === CLUSTER).map((s) => s.input.name));
  const accountClusters: string[] = [];
  for (const s of steps) {
    if (s.type === CLUSTER || !EKS_TYPES.includes(s.type)) continue;
    const n = s.input.clusterName;
    if (typeof n !== 'string') continue;
    if (!n.startsWith('${cdkpf:cluster:')) s.input.clusterName = TOKEN.cluster(n);
    const tok = s.input.clusterName;
    if (!ours.has(tok) && !accountClusters.includes(tok)) accountClusters.push(tok);
  }
  return { steps, accountClusters };
}

/** クラスター名の英数字を乱数に替える（長さと記号は残す）。 */
export function scrambleName(name: string): string {
  const b = randomBytes(name.length);
  const lower = 'abcdefghijklmnopqrstuvwxyz';
  const upper = lower.toUpperCase();
  return [...name].map((ch, i) => {
    if (/[a-z]/.test(ch)) return lower[b[i] % 26];
    if (/[A-Z]/.test(ch)) return upper[b[i] % 26];
    if (/[0-9]/.test(ch)) return String(b[i] % 10);
    return ch;
  }).join('');
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, values: Record<string, string>, names: Record<string, string>): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m) => {
    const x = values[m];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  const out = JSON.parse(s);
  const walk = (x: any): any => {
    if (typeof x === 'string') return names[x] ?? x;
    if (Array.isArray(x)) return x.map(walk);
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
    return x;
  };
  return walk(out);
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly eks: EKSClient; readonly ec2: ec2.EC2Client; readonly ssm: SSMClient; readonly iam: iam.IAMClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      eks: new EKSClient(clientConfig(conn)), ec2: new ec2.EC2Client(clientConfig(conn)), ssm: new SSMClient(clientConfig(conn)), iam: new iam.IAMClient(clientConfig(conn)),
    };
    localOnly(c.iam, host);
    localOnly(c.eks, host);
    localOnly(c.ec2, host);
    localOnly(c.ssm, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const notFound = (e: any) => /NotFound/.test(String(e?.name ?? '')) || /NotFound/.test(String(e?.Code ?? ''));

/** 状態が落ち着くまで待つ（CREATING / UPDATING / DELETING の間）。消えたら undefined。 */
async function poll<T>(get: () => Promise<T | undefined>, status: (x: T) => string | undefined): Promise<T | undefined> {
  let last: T | undefined;
  for (let i = 0; i < 160; i++) {
    try {
      last = await get();
    } catch (e) {
      if (notFound(e)) return undefined;
      throw e;
    }
    const s = last === undefined ? undefined : status(last);
    if (s === undefined || !/^(CREATING|UPDATING|DELETING|PENDING)$/.test(s)) return last;
    await sleep(250);
  }
  return last;
}

/** 消えるまで待つ（ResourceNotFound まで）。 */
async function gone(get: () => Promise<unknown>): Promise<void> {
  for (let i = 0; i < 160; i++) {
    try {
      await get();
    } catch (e) {
      if (notFound(e)) return;
      throw e;
    }
    await sleep(250);
  }
}

/** 接続ごとに 1 つ作る、テンプレートの外のクラスター用の VPC とサブネット（2 つの AZ）。 */
const accountNetwork = new WeakMap<EmulatorConnection, Promise<string[]>>();
function accountSubnets(conn: EmulatorConnection): Promise<string[]> {
  let p = accountNetwork.get(conn);
  if (!p) {
    p = (async () => {
      const c = clients(conn).ec2;
      const vpc = (await c.send(new ec2.CreateVpcCommand({ CidrBlock: '10.250.0.0/16' }))).Vpc!.VpcId!;
      const a = (await c.send(new ec2.CreateSubnetCommand({ VpcId: vpc, CidrBlock: '10.250.0.0/24', AvailabilityZone: 'us-east-1a' }))).Subnet!.SubnetId!;
      const b = (await c.send(new ec2.CreateSubnetCommand({ VpcId: vpc, CidrBlock: '10.250.1.0/24', AvailabilityZone: 'us-east-1b' }))).Subnet!.SubnetId!;
      return [a, b];
    })();
    p.catch(() => accountNetwork.delete(conn));
    accountNetwork.set(conn, p);
  }
  return p;
}

/** 往復比較用: API が返さない入力（作成時だけの指示）と空のリストは比べない。 */
export function roundTripView(type: string, input: Record<string, any>): Record<string, any> {
  const strip = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(strip);
    if (!isObj(v)) return v;
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) if (!(Array.isArray(x) && x.length === 0)) o[k] = strip(x);
    return o;
  };
  const out = strip(clone(input)) as Record<string, any>;
  if (type === CLUSTER) {
    // 作成のときだけの指示で、DescribeCluster は返さない
    delete out.bootstrapSelfManagedAddons;
    if (isObj(out.accessConfig)) delete out.accessConfig.bootstrapClusterCreatorAdminPermissions;
    // ログは種類ごとに有効 / 無効の 2 つに分けて返る（比べるのは有効にした種類が有効なことだけ: call で別に見る）
    delete out.logging;
  }
  if (type === NODEGROUP) {
    // 起動テンプレートは ID か名前のどちらかで書き、両方と版が返る
    if (isObj(out.launchTemplate)) {
      const lt = out.launchTemplate;
      out.launchTemplate = lt.id !== undefined ? { id: lt.id } : { name: lt.name };
    }
  }
  if (type === ADDON) delete out.resolveConflicts;
  return out;
}

const STATUS_OK: Readonly<Record<string, readonly string[]>> = {
  [CLUSTER]: ['ACTIVE'],
  [NODEGROUP]: ['ACTIVE'],
  [FARGATE]: ['ACTIVE'],
  [ADDON]: ['ACTIVE', 'DEGRADED'],
  [IDP]: ['ACTIVE'],
};

interface Created { readonly step: Step; readonly sent: Record<string, any>; readonly key: Record<string, any> }

async function createEks(c: EKSClient, s: Step, sent: Record<string, any>): Promise<Record<string, any>> {
  switch (s.type) {
    case CLUSTER: await c.send(new CreateClusterCommand(sent as any)); return { name: sent.name };
    case NODEGROUP: await c.send(new CreateNodegroupCommand(sent as any)); return { clusterName: sent.clusterName, nodegroupName: sent.nodegroupName };
    case FARGATE: await c.send(new CreateFargateProfileCommand(sent as any)); return { clusterName: sent.clusterName, fargateProfileName: sent.fargateProfileName };
    case ACCESS_ENTRY: await c.send(new CreateAccessEntryCommand(sent as any)); return { clusterName: sent.clusterName, principalArn: sent.principalArn };
    case ADDON: await c.send(new CreateAddonCommand(sent as any)); return { clusterName: sent.clusterName, addonName: sent.addonName };
    case POD_IDENTITY: {
      const r = await c.send(new CreatePodIdentityAssociationCommand(sent as any));
      return { clusterName: sent.clusterName, associationId: r.association?.associationId };
    }
    default:
      await c.send(new AssociateIdentityProviderConfigCommand(sent as any));
      return { clusterName: sent.clusterName, identityProviderConfig: { type: 'oidc', name: sent.oidc.identityProviderConfigName } };
  }
}

async function describeEks(c: EKSClient, type: string, key: Record<string, any>): Promise<any> {
  switch (type) {
    case CLUSTER: return (await c.send(new DescribeClusterCommand(key as any))).cluster;
    case NODEGROUP: return (await c.send(new DescribeNodegroupCommand(key as any))).nodegroup;
    case FARGATE: return (await c.send(new DescribeFargateProfileCommand(key as any))).fargateProfile;
    case ACCESS_ENTRY: return (await c.send(new DescribeAccessEntryCommand(key as any))).accessEntry;
    case ADDON: return (await c.send(new DescribeAddonCommand(key as any))).addon;
    case POD_IDENTITY: return (await c.send(new DescribePodIdentityAssociationCommand(key as any))).association;
    default: {
      const got = (await c.send(new DescribeIdentityProviderConfigCommand(key as any))).identityProviderConfig?.oidc;
      return got === undefined ? undefined : { clusterName: got.clusterName, status: got.status, tags: got.tags, oidc: got };
    }
  }
}

async function removeEks(c: EKSClient, type: string, key: Record<string, any>): Promise<void> {
  const send = async () => {
    switch (type) {
      case CLUSTER: return c.send(new DeleteClusterCommand(key as any));
      case NODEGROUP: return c.send(new DeleteNodegroupCommand(key as any));
      case FARGATE: return c.send(new DeleteFargateProfileCommand(key as any));
      case ACCESS_ENTRY: return c.send(new DeleteAccessEntryCommand(key as any));
      case ADDON: return c.send(new DeleteAddonCommand(key as any));
      case POD_IDENTITY: return c.send(new DeletePodIdentityAssociationCommand(key as any));
      default: return c.send(new DisassociateIdentityProviderConfigCommand(key as any));
    }
  };
  // 待ちのある削除（クラスターは子が消えるまで断る）は少し待って繰り返す
  for (let i = 0; ; i++) {
    try {
      await send();
      break;
    } catch (e) {
      if (notFound(e)) return;
      if (i >= 40) throw e;
      await sleep(250);
    }
  }
  if (type === CLUSTER || type === NODEGROUP || type === FARGATE || type === ADDON || type === IDP) await gone(() => describeEks(c, type, key).then((x) => { if (x === undefined) throw Object.assign(new Error('gone'), { name: 'ResourceNotFoundException' }); }));
}

async function settle(c: EKSClient, type: string, key: Record<string, any>): Promise<any> {
  if (!STATUS_OK[type]) return describeEks(c, type, key);
  return poll(() => describeEks(c, type, key), (x: any) => x?.status);
}

/** IAM のロール / ユーザーを作る（エミュレータの EKS はアドオンのサービスアカウントロールが在るかを見る。実測）。 */
async function createIam(c: iam.IAMClient, s: Step, sent: Record<string, any>, values: Record<string, string>, cleanup: (() => Promise<unknown>)[]): Promise<void> {
  if (s.type === USER) {
    const u = (await c.send(new iam.CreateUserCommand(sent as any))).User!;
    cleanup.push(() => c.send(new iam.DeleteUserCommand({ UserName: u.UserName })));
    values[TOKEN.ref(s.id)] = u.UserName!;
    values[TOKEN.att(s.id, 'Arn')] = u.Arn!;
    return;
  }
  const { ManagedPolicyArns: managed, ...create } = sent;
  const r = (await c.send(new iam.CreateRoleCommand(create as any))).Role!;
  cleanup.push(() => c.send(new iam.DeleteRoleCommand({ RoleName: r.RoleName })));
  for (const arn of (managed as string[] | undefined) ?? []) {
    await c.send(new iam.AttachRolePolicyCommand({ RoleName: r.RoleName, PolicyArn: arn }));
    cleanup.push(() => c.send(new iam.DetachRolePolicyCommand({ RoleName: r.RoleName, PolicyArn: arn })));
  }
  values[TOKEN.ref(s.id)] = r.RoleName!;
  values[TOKEN.att(s.id, 'Arn')] = r.Arn!;
  values[TOKEN.att(s.id, 'RoleId')] = r.RoleId!;
}

/** EC2 の前提リソースを作り、Ref / GetAtt の値と後片付けを返す。 */
async function createEc2(c: ec2.EC2Client, s: Step, sent: Record<string, any>, values: Record<string, string>, cleanup: (() => Promise<unknown>)[]): Promise<void> {
  const put = (attrs: Record<string, string | undefined>, ref: string) => {
    values[TOKEN.ref(s.id)] = ref;
    for (const [k, v] of Object.entries(attrs)) if (v !== undefined) values[TOKEN.att(s.id, k)] = v;
  };
  switch (s.type) {
    case VPC: {
      const v = (await c.send(new ec2.CreateVpcCommand(sent as any))).Vpc!;
      cleanup.push(() => c.send(new ec2.DeleteVpcCommand({ VpcId: v.VpcId })));
      const sg = (await c.send(new ec2.DescribeSecurityGroupsCommand({ Filters: [{ Name: 'vpc-id', Values: [v.VpcId!] }, { Name: 'group-name', Values: ['default'] }] }))).SecurityGroups?.[0]?.GroupId;
      put({ VpcId: v.VpcId, CidrBlock: v.CidrBlock, DefaultSecurityGroup: sg }, v.VpcId!);
      return;
    }
    case SUBNET: {
      const sn = (await c.send(new ec2.CreateSubnetCommand({ ...sent, MapPublicIpOnLaunch: undefined } as any))).Subnet!;
      cleanup.push(() => c.send(new ec2.DeleteSubnetCommand({ SubnetId: sn.SubnetId })));
      if (sent.MapPublicIpOnLaunch !== undefined) {
        await c.send(new ec2.ModifySubnetAttributeCommand({ SubnetId: sn.SubnetId, MapPublicIpOnLaunch: { Value: sent.MapPublicIpOnLaunch } }));
      }
      put({ SubnetId: sn.SubnetId, VpcId: sn.VpcId, AvailabilityZone: sn.AvailabilityZone, AvailabilityZoneId: sn.AvailabilityZoneId, CidrBlock: sn.CidrBlock }, sn.SubnetId!);
      return;
    }
    case SG: {
      const g = await c.send(new ec2.CreateSecurityGroupCommand(sent as any));
      cleanup.push(() => c.send(new ec2.DeleteSecurityGroupCommand({ GroupId: g.GroupId })));
      put({ GroupId: g.GroupId, VpcId: sent.VpcId }, g.GroupId!);
      return;
    }
    case IGW: {
      const g = (await c.send(new ec2.CreateInternetGatewayCommand({}))).InternetGateway!;
      cleanup.push(() => c.send(new ec2.DeleteInternetGatewayCommand({ InternetGatewayId: g.InternetGatewayId })));
      put({ InternetGatewayId: g.InternetGatewayId }, g.InternetGatewayId!);
      return;
    }
    case IGW_ATTACH:
      await c.send(new ec2.AttachInternetGatewayCommand(sent as any));
      cleanup.push(() => c.send(new ec2.DetachInternetGatewayCommand(sent as any)));
      put({}, `cdkpf-${s.id}`);
      return;
    case RTB: {
      const t = (await c.send(new ec2.CreateRouteTableCommand(sent as any))).RouteTable!;
      cleanup.push(() => c.send(new ec2.DeleteRouteTableCommand({ RouteTableId: t.RouteTableId })));
      put({ RouteTableId: t.RouteTableId }, t.RouteTableId!);
      return;
    }
    case ROUTE:
      await c.send(new ec2.CreateRouteCommand(sent as any));
      cleanup.push(() => c.send(new ec2.DeleteRouteCommand({ RouteTableId: sent.RouteTableId, DestinationCidrBlock: sent.DestinationCidrBlock })));
      put({}, `cdkpf-${s.id}`);
      return;
    case RTB_ASSOC: {
      const a = await c.send(new ec2.AssociateRouteTableCommand(sent as any));
      cleanup.push(() => c.send(new ec2.DisassociateRouteTableCommand({ AssociationId: a.AssociationId })));
      put({}, a.AssociationId!);
      return;
    }
    default: {
      const lt = (await c.send(new ec2.CreateLaunchTemplateCommand(sent as any))).LaunchTemplate!;
      cleanup.push(() => c.send(new ec2.DeleteLaunchTemplateCommand({ LaunchTemplateId: lt.LaunchTemplateId })));
      put({
        LaunchTemplateId: lt.LaunchTemplateId,
        LatestVersionNumber: String(lt.LatestVersionNumber ?? 1),
        DefaultVersionNumber: String(lt.DefaultVersionNumber ?? 1),
      }, lt.LaunchTemplateId!);
    }
  }
}

/** 同じ API 入力への答えは使い回す（多くの pass テンプレートが同じ形をしている）。 */
const answers = new WeakMap<EmulatorConnection, Map<string, EmulatorOutcome>>();

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: EksApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  let memo = answers.get(conn);
  if (!memo) { memo = new Map(); answers.set(conn, memo); }
  const key = JSON.stringify(canonicalJson(input));
  const hit = memo.get(key);
  if (hit) return hit;
  const out = await callOnce(conn, input);
  if (out.outcome !== 'inconclusive') memo.set(key, out);
  return out;
}

async function callOnce(conn: EmulatorConnection, input: EksApiInput): Promise<EmulatorOutcome> {
  const c = clients(conn);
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
  const values: Record<string, string> = {};
  const names: Record<string, string> = {};
  const hex = randomBytes(4).toString('hex');
  // クラスター名（テンプレートが書いたもの・生成するもの・外のもの）を呼び出しごとの名前に
  const scan = (v: unknown): void => {
    if (typeof v === 'string') {
      for (const m of v.matchAll(TOKEN_RE)) {
        if (m[1] === 'cluster' && values[m[0]] === undefined) values[m[0]] = scrambleName(m[2]);
      }
    } else if (Array.isArray(v)) {v.forEach(scan);} else if (isObj(v)) {Object.values(v).forEach(scan);}
  };
  scan(input);
  for (const s of input.steps) names[TOKEN.name(s.id)] = `cdkpf-${s.id}-${hex}`;
  try {
    // 公開 SSM パラメータ
    const ssmPaths = [...JSON.stringify(input).matchAll(/\$\{cdkpf:ssm:([^}]+)\}/g)].map((m) => m[1]);
    for (const p of new Set(ssmPaths)) {
      try {
        values[TOKEN.ssm(p)] = (await c.ssm.send(new GetParameterCommand({ Name: p }))).Parameter!.Value!;
      } catch (e) {
        return fail(`ssm ${p}`, e);
      }
    }
    // テンプレートの外のクラスター
    for (const tok of input.accountClusters) {
      try {
        const subnetIds = await accountSubnets(conn);
        const name = values[tok];
        await c.eks.send(new CreateClusterCommand({
          name,
          roleArn: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-account-state`,
          resourcesVpcConfig: { subnetIds },
          accessConfig: { authenticationMode: 'API_AND_CONFIG_MAP' },
        }));
        cleanup.push(() => removeEks(c.eks, CLUSTER, { name }));
        await settle(c.eks, CLUSTER, { name });
      } catch (e) {
        return fail(`account state cluster ${tok}`, e);
      }
    }
    const created: Created[] = [];
    for (const s of input.steps) {
      let sent: Record<string, any>;
      try {
        sent = replaceTokens(s.input, values, names);
      } catch (e) {
        return fail(`tokens ${s.id}`, e);
      }
      if (PREREQ_TYPES.includes(s.type)) {
        try {
          if (IAM_TYPES.includes(s.type)) await createIam(c.iam, s, sent, values, cleanup);
          else await createEc2(c.ec2, s, sent, values, cleanup);
        } catch (e) {
          return fail(`ec2 ${s.type} ${s.id}`, e);
        }
        continue;
      }
      let key: Record<string, any>;
      try {
        key = await createEks(c.eks, s, sent);
      } catch (e) {
        return reject(e, `create ${s.id}`);
      }
      cleanup.push(() => removeEks(c.eks, s.type, key));
      let got: any;
      try {
        got = await settle(c.eks, s.type, key);
      } catch (e) {
        return fail(`describe ${s.id}`, e);
      }
      const ok = STATUS_OK[s.type];
      if (ok && !ok.includes(String(got?.status))) {
        const issues = (got?.health?.issues ?? []).map((x: any) => `${x.code ?? ''}: ${x.message ?? ''}`).join('; ');
        if (/FAILED/.test(String(got?.status))) return { outcome: 'rejected', errorCode: String(got?.status), errorMessage: issues };
        return { outcome: 'inconclusive', stage: 'settle', errorCode: String(got?.status), errorMessage: issues };
      }
      if (s.type === ACCESS_ENTRY) {
        for (const ap of s.accessPolicies ?? []) {
          try {
            await c.eks.send(new AssociateAccessPolicyCommand({ ...replaceTokens(ap, values, names), clusterName: sent.clusterName, principalArn: sent.principalArn } as any));
          } catch (e) {
            return reject(e, `associate access policy ${s.id}`);
          }
        }
      }
      created.push({ step: s, sent, key });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      let got: any;
      try {
        got = await describeEks(c.eks, x.step.type, x.key);
      } catch (e) {
        return fail(`get ${x.step.id}`, e);
      }
      const view = roundTripView(x.step.type, x.sent);
      mismatches.push(...subsetMismatches(canonicalJson(view), canonicalJson(got), `${x.step.id}.`));
      if (x.step.type === CLUSTER && x.sent.logging) {
        const want: string[] = x.sent.logging.clusterLogging[0].types;
        const on = new Set((got?.logging?.clusterLogging ?? []).filter((l: any) => l.enabled).flatMap((l: any) => l.types ?? []));
        for (const t of want) if (!on.has(t)) mismatches.push(`${x.step.id}.logging: ${t} is not enabled`);
      }
      if (x.step.type === ACCESS_ENTRY && x.step.accessPolicies?.length) {
        try {
          const l = (await c.eks.send(new ListAssociatedAccessPoliciesCommand({ clusterName: x.sent.clusterName, principalArn: x.sent.principalArn }))).associatedAccessPolicies ?? [];
          const arns = new Set(l.map((a) => a.policyArn));
          for (const ap of x.step.accessPolicies) if (!arns.has(ap.policyArn)) mismatches.push(`${x.step.id}.accessPolicies: ${ap.policyArn} is not associated`);
        } catch (e) {
          return fail(`list access policies ${x.step.id}`, e);
        }
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするリソース（`Main`、無ければ論理 ID 順で最初の EKS リソース）。 */
export function targetOf(template: any): string {
  const rs: Record<string, any> = template?.Resources ?? {};
  if (EKS_TYPES.includes(rs.Main?.Type)) return 'Main';
  const id = Object.keys(rs).sort().find((x) => EKS_TYPES.includes(rs[x]?.Type));
  if (!id) throw new MapperError('no AWS::EKS resource');
  return id;
}

export function propsOf(template: any): Record<string, any> {
  const p = template.Resources[targetOf(template)].Properties;
  return isObj(p) ? p : {};
}

export function withProps(template: any, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[targetOf(template)].Properties = clone(props);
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
  AuthenticationMode: ['CONFIG_MAP', 'API', 'API_AND_CONFIG_MAP', 'api'],
  IpFamily: ['ipv4', 'ipv6', 'IPV4'],
  SupportType: ['STANDARD', 'EXTENDED', 'standard'],
  AmiType: ['AL2023_x86_64_STANDARD', 'AL2023_ARM_64_STANDARD', 'AL2_x86_64', 'AL2_ARM_64', 'BOTTLEROCKET_x86_64', 'BOTTLEROCKET_ARM_64', 'WINDOWS_CORE_2022_x86_64', 'CUSTOM', 'al2023_x86_64_standard'],
  CapacityType: ['ON_DEMAND', 'SPOT', 'CAPACITY_BLOCK', 'on_demand'],
  Effect: ['NO_SCHEDULE', 'NO_EXECUTE', 'PREFER_NO_SCHEDULE', 'NoSchedule'],
  ResolveConflicts: ['NONE', 'OVERWRITE', 'PRESERVE', 'none'],
  Version: ['1.29', '1.30', '1.31', '1.32', '1.33', '1.34', '1.35', '1.36', '1.37', '1.36.0'],
  Tier: ['standard', 'tier-xl', 'tier-2xl', 'tier-4xl', 'STANDARD'],
  ControlPlaneEgressMode: ['AWS_MANAGED', 'CUSTOMER_MANAGED'],
  UpdateStrategy: ['DEFAULT', 'MINIMAL', 'default'],
};
/** 親のキーで決まる Type の列挙（場所ごとに意味が違う）。 */
const TYPE_ENUMS: Record<string, unknown[]> = {
  '': ['STANDARD', 'EC2_LINUX', 'EC2_WINDOWS', 'FARGATE_LINUX', 'HYBRID_LINUX', 'EC2', 'standard', 'oidc', 'OIDC'],
  AccessScope: ['cluster', 'namespace', 'CLUSTER'],
  ScoringStrategy: ['LeastAllocated', 'MostAllocated', 'leastAllocated'],
  EnabledTypes: ['api', 'audit', 'authenticator', 'controllerManager', 'scheduler', 'API'],
};

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number') for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v)) for (const n of numberSamples(Number(v))) yield ['number', setAt(base, at, String(n))];
    const parentKey = (at.length === 1 ? '' : [...at.slice(0, -1)].reverse().find((k) => typeof k === 'string')) as string | undefined;
    const enums = key === 'Type' && parentKey !== undefined ? TYPE_ENUMS[parentKey] : ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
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
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

const NAMES = ['a'.repeat(63), 'a'.repeat(64), 'a'.repeat(100), 'a'.repeat(101), 'a b', 'a.b', 'a_b-C9', '-a', '_a', '9a', ''];
const NAME_KEYS = ['Name', 'NodegroupName', 'FargateProfileName', 'IdentityProviderConfigName', 'Username', 'Namespace', 'ServiceAccount'];

/** 名前の文字種と長さの両側。 */
function* gNames(base: P): Gen {
  for (const k of NAME_KEYS) if (k in base) for (const n of NAMES) yield ['name', { ...clone(base), [k]: n }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const eks: ApiFamily = {
  name: 'eks',
  resourceTypes: [...EKS_TYPES],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-eks-')).sort(),
  translationLoss: {},
  notApplicable: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const base = clone(propsOf(pass));
    let failProps: P | undefined;
    try {
      failProps = targetOf(fail) === targetOf(pass) && fail.Resources[targetOf(fail)].Type === pass.Resources[targetOf(pass)].Type ? propsOf(fail) : undefined;
    } catch { failProps = undefined; }
    if (failProps) for (const [kind, p] of gFromFail(base, failProps)) yield [kind, withProps(pass, p)];
    for (const g of GENERIC) for (const [kind, p] of g(base)) yield [kind, withProps(pass, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const id = targetOf(template);
    const props = propsOf(template);
    for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, deleteAt(props, at))];
  },
  focus: (template) => {
    try {
      return propsOf(template);
    } catch (e) {
      return String((e as Error).message);
    }
  },
};
