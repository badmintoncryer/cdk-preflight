/**
 * emulator-sweep の EC2 ファミリー（セキュリティグループを除く。そちらは ec2-securitygroup ファミリー）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの EC2 リソースを参照の順（Ref / Fn::GetAtt / DependsOn）に
 * エミュレータの EC2 に作り、どれか 1 つでも拒否されれば拒否（スタックと同じ）。リソースタイプごとの呼び出し:
 *   VPC -> CreateVpc（+ EnableDnsSupport / EnableDnsHostnames を ModifyVpcAttribute）、VPCCidrBlock -> AssociateVpcCidrBlock、
 *   Subnet -> CreateSubnet（+ AssignIpv6AddressOnCreation / MapPublicIpOnLaunch / EnableDns64 / EnableLniAtDeviceIndex /
 *   PrivateDnsNameOptionsOnLaunch を ModifySubnetAttribute で 1 つずつ）、SecurityGroup -> CreateSecurityGroup（規則は書けない、
 *   ec2-securitygroup の領分）、InternetGateway、VPCGatewayAttachment -> AttachInternetGateway / AttachVpnGateway、RouteTable、
 *   Route、NetworkAcl、NetworkAclEntry（Icmp -> IcmpTypeCode）、Volume -> CreateVolume（+ AutoEnableIO を ModifyVolumeAttribute、
 *   available まで待つ）、LaunchTemplate -> CreateLaunchTemplate、Instance -> RunInstances（MinCount / MaxCount 1、running まで待つ、
 *   + SourceDestCheck を ModifyInstanceAttribute、Volumes を AttachVolume）、EIP -> AllocateAddress（+ InstanceId を AssociateAddress）、
 *   EIPAssociation -> AssociateAddress（EIP -> PublicIp）、NatGateway（available まで待つ、failed は拒否）、VPCEndpoint
 *   （PolicyDocument のオブジェクトは JSON 文字列に）、PlacementGroup（名前は生成）、PrefixList -> CreateManagedPrefixList、
 *   DHCPOptions -> CreateDhcpOptions（項目 -> domain-name などのキー）、KeyPair -> CreateKeyPair / ImportKeyPair、
 *   NetworkInterface（GroupSet -> Groups、+ SourceDestCheck）、SubnetCidrReservation、FlowLog -> CreateFlowLogs（ResourceId ->
 *   ResourceIds、Unsuccessful は拒否）、TransitGateway（オプションは Options に）、TransitGatewayRouteTable / Route /
 *   VpcAttachment / Attachment、CustomerGateway、VPNGateway、VPNConnection（オプションは Options に、
 *   VpnTunnelOptionsSpecifications -> Options.TunnelOptions）、InstanceEventWindow、TrafficMirrorTarget、SecondaryNetwork。
 * テンプレートの AWS::S3::Bucket（名前は生成）と AWS::Logs::LogGroup はフローログの送り先として作る（失敗は inconclusive）。
 *
 * 入れ子のプロパティは SDK（client-ec2）の入力モデルに沿って写す。EC2 は CloudFormation と API の名前がほぼ同じ（PascalCase）
 * なので、違うもの（RENAMES、CreditSpecification.CPUCredits -> CpuCredits など）だけを表に持ち、モデルに無い名前は MapperError。
 * タグは TagSpecifications に。パラメータは Default だけを読み、`AWS::SSM::Parameter::Value<...>` の `/aws/service/...` は
 * エミュレータの SSM の公開パラメータで引く（AMI はそれで実在のものになる）。ClientVpnEndpoint は証明書が要るので MapperError。
 * 読み戻しは主なタイプだけ Describe で（送った値のうち同じ名前で戻る項目を比べる）。後片付けは逆順（インスタンスは terminated、
 * NAT ゲートウェイは deleted まで待ってからサブネットと VPC）。
 */
import { execFileSync } from 'child_process';
import { randomBytes } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
// eslint-disable-next-line import/no-extraneous-dependencies
import { ACMClient, ImportCertificateCommand } from '@aws-sdk/client-acm';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as ec2 from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CloudWatchLogsClient, CreateLogGroupCommand, DeleteLogGroupCommand, PutRetentionPolicyCommand } from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateBucketCommand, DeleteBucketCommand, S3Client } from '@aws-sdk/client-s3';
// eslint-disable-next-line import/no-extraneous-dependencies
import { GetParameterCommand, SSMClient } from '@aws-sdk/client-ssm';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const T = (n: string) => `AWS::EC2::${n}`;
export const VPC = T('VPC');
export const VPC_CIDR = T('VPCCidrBlock');
export const SUBNET = T('Subnet');
export const SG = T('SecurityGroup');
export const IGW = T('InternetGateway');
export const GW_ATTACH = T('VPCGatewayAttachment');
export const RTB = T('RouteTable');
export const ROUTE = T('Route');
export const NACL = T('NetworkAcl');
export const NACL_ENTRY = T('NetworkAclEntry');
export const VOLUME = T('Volume');
export const LT = T('LaunchTemplate');
export const INSTANCE = T('Instance');
export const EIP = T('EIP');
export const EIP_ASSOC = T('EIPAssociation');
export const NATGW = T('NatGateway');
export const VPCE = T('VPCEndpoint');
export const PG = T('PlacementGroup');
export const PL = T('PrefixList');
export const DHCP = T('DHCPOptions');
export const KEY = T('KeyPair');
export const ENI = T('NetworkInterface');
export const SCR = T('SubnetCidrReservation');
export const FLOW = T('FlowLog');
export const TGW = T('TransitGateway');
export const TGW_RTB = T('TransitGatewayRouteTable');
export const TGW_ROUTE = T('TransitGatewayRoute');
export const TGW_VPC_ATT = T('TransitGatewayVpcAttachment');
export const TGW_ATT = T('TransitGatewayAttachment');
export const CGW = T('CustomerGateway');
export const VGW = T('VPNGateway');
export const VPN = T('VPNConnection');
export const IEW = T('InstanceEventWindow');
export const TMT = T('TrafficMirrorTarget');
export const SECNET = T('SecondaryNetwork');
export const CVPN = T('ClientVpnEndpoint');
export const CVPN_AUTH = T('ClientVpnAuthorizationRule');
export const BUCKET = 'AWS::S3::Bucket';
export const LOG_GROUP = 'AWS::Logs::LogGroup';

/** 作る順の下地（参照の順が決まらないときの並び）。 */
export const ORDER: readonly string[] = [
  VPC, VPC_CIDR, DHCP, PL, KEY, PG, IGW, VGW, CGW, TGW, SECNET, SUBNET, SG, GW_ATTACH, RTB, NACL, NACL_ENTRY, SCR, EIP, NATGW,
  ROUTE, VPCE, ENI, VOLUME, LT, INSTANCE, EIP_ASSOC, TGW_RTB, TGW_VPC_ATT, TGW_ATT, TGW_ROUTE, VPN, IEW, TMT, BUCKET, LOG_GROUP, FLOW,
  CVPN, CVPN_AUTH,
];
/** 作るのに失敗しても拒否とは言わない前提リソース（EC2 の外）。 */
const STAND_INS: readonly string[] = [BUCKET, LOG_GROUP];
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];
const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'CreationPolicy', 'UpdatePolicy'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- tokens

/** 呼び出しのときにしか決まらない値はトークンにしておく（API 入力は決定的、call が置き換える）。 */
export const TOKEN = {
  ref: (id: string) => `\${cdkpf:ref:${id}}`,
  att: (id: string, attr: string) => `\${cdkpf:att:${id}.${attr}}`,
  /** VPC の IPv6 ブロック（/56）を /bits に切った index 番目。 */
  cidr6: (vpcId: string, index: number, bits: number) => `\${cdkpf:cidr6:${vpcId}.${index}.${bits}}`,
  /** AWS の公開 SSM パラメータ（エミュレータの SSM で引く）。 */
  ssm: (name: string) => `\${cdkpf:ssm:${name}}`,
  /** CloudFormation が生成する名前（呼び出しごとの乱数に替える）。 */
  name: (id: string) => `cdkpf-${id}-NAME`,
  /** テンプレートにリテラルで書かれた VPC / サブネット / ルートテーブル / SG の Id（呼び出しごとに作る代役に替える）。 */
  lit: (id: string) => `\${cdkpf:lit:${id}}`,
  /** ACM 証明書の代役（自己署名を取り込む。エミュレータは証明書を引き、無ければ Certificate not found）。 */
  cert: (key: string) => `\${cdkpf:cert:${key}}`,
};
const TOKEN_RE = /\$\{cdkpf:(ref|att|cidr6|ssm|lit|cert):([^}]+)\}/g;
/** bench の証明書（SSM のフィクスチャ）と、テンプレートが書くゼロの UUID の証明書 ARN（このアカウント・リージョン）。 */
const CERT_FIXTURE = /^\{\{resolve:ssm:\/cdkpf\/fixtures\/acm\/[^}]+\}\}$/;
const CERT_PLACEHOLDER = /^arn:aws:acm:us-east-1:000000000000:certificate\/00000000-0000-0000-0000-0000000000(\d\d)$/;
/** 代役を作るリテラルの Id（bench のテンプレートの既定 VPC などの形。エミュレータは存在しない Id を断る）。 */
export const LITERAL_ID_RE = /^(vpc|subnet|rtb|sg)-(?:[0-9a-f]{8}|[0-9a-f]{17})$/;

/** Ref / GetAtt で返せる値（作った後に分かる値の名前）。Ref は ATTRS の先頭と同じ値とは限らないので別に持つ。 */
export const ATTRS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['VpcId', 'CidrBlock', 'DefaultSecurityGroup', 'DefaultNetworkAcl', 'Ipv6CidrBlock'],
  [VPC_CIDR]: ['Id', 'Ipv6CidrBlock'],
  [SUBNET]: ['SubnetId', 'VpcId', 'AvailabilityZone', 'AvailabilityZoneId', 'CidrBlock', 'NetworkAclAssociationId'],
  [SG]: ['GroupId', 'VpcId'],
  [IGW]: ['InternetGatewayId'],
  [GW_ATTACH]: [],
  [RTB]: ['RouteTableId'],
  [ROUTE]: [],
  [NACL]: ['Id'],
  [NACL_ENTRY]: ['Id'],
  [VOLUME]: ['VolumeId'],
  [LT]: ['LaunchTemplateId', 'LatestVersionNumber', 'DefaultVersionNumber'],
  [INSTANCE]: ['InstanceId', 'AvailabilityZone', 'PrivateIp', 'PrivateDnsName', 'PublicIp', 'PublicDnsName', 'VpcId'],
  [EIP]: ['AllocationId', 'PublicIp'],
  [EIP_ASSOC]: ['Id'],
  [NATGW]: ['NatGatewayId'],
  [VPCE]: ['Id'],
  [PG]: ['GroupName'],
  [PL]: ['PrefixListId', 'Arn', 'Version', 'OwnerId'],
  [DHCP]: ['DhcpOptionsId'],
  [KEY]: ['KeyPairId', 'KeyFingerprint'],
  [ENI]: ['Id', 'PrimaryPrivateIpAddress'],
  [SCR]: ['Id'],
  [FLOW]: ['Id'],
  [TGW]: ['Id', 'TransitGatewayArn'],
  [TGW_RTB]: ['TransitGatewayRouteTableId'],
  [TGW_ROUTE]: [],
  [TGW_VPC_ATT]: ['Id'],
  [TGW_ATT]: ['Id'],
  [CGW]: ['CustomerGatewayId'],
  [VGW]: ['VPNGatewayId'],
  [VPN]: ['VpnConnectionId'],
  [IEW]: ['InstanceEventWindowId'],
  [TMT]: ['Id'],
  [SECNET]: ['SecondaryNetworkId', 'SecondaryNetworkArn'],
  [CVPN]: [],
  [CVPN_AUTH]: [],
  [BUCKET]: ['Arn', 'BucketName'],
  [LOG_GROUP]: ['Arn'],
};

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

type Resources = Record<string, any>;
interface Ctx { readonly res: Resources; readonly params: Record<string, any> }

/** AWS が公開する SSM パラメータ（AMI など）だけを引く。ほかの動的参照はアカウントの状態なので写さない。 */
const PUBLIC_SSM = /^\{\{resolve:ssm:(\/aws\/service\/[^}:]+)\}\}$/;

function refValue(id: string, ctx: Ctx, where: string): unknown {
  if (PSEUDO[id] !== undefined) return PSEUDO[id];
  const p = ctx.params[id];
  if (p !== undefined) {
    if (!isObj(p)) throw new MapperError(`${where}: parameter ${id} is not an object`);
    if (p.Default === undefined) throw new MapperError(`${where}: parameter ${id} has no Default`);
    const t = String(p.Type ?? '');
    if (/^AWS::SSM::Parameter::Value<.+>$/.test(t)) {
      if (typeof p.Default !== 'string' || !p.Default.startsWith('/aws/service/')) throw new MapperError(`${where}: SSM parameter ${id} is not a public /aws/service/ parameter`);
      return TOKEN.ssm(p.Default);
    }
    if (t.startsWith('List<') || t === 'CommaDelimitedList') return String(p.Default).split(',');
    return p.Default;
  }
  const r = ctx.res[id];
  if (r !== undefined && ORDER.includes(r.Type)) return TOKEN.ref(id);
  throw new MapperError(`${where}: Ref to ${JSON.stringify(id)} cannot be resolved`);
}

function attValue(id: string, attr: string, ctx: Ctx, where: string): unknown {
  const t = ctx.res[id]?.Type;
  // VPC の Ipv6CidrBlocks はリスト（Amazon 提供の /56 を 1 つだけ扱う）
  if (t === VPC && attr === 'Ipv6CidrBlocks') return [TOKEN.att(id, 'Ipv6CidrBlock')];
  if (t === ENI && attr === 'SecondaryPrivateIpAddresses') throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} is not mapped`);
  if (t !== undefined && ATTRS[t]?.includes(attr)) return TOKEN.att(id, attr);
  throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} cannot be resolved`);
}

const ATT_IPV6_RE = /^\$\{cdkpf:att:([^.}]+)\.Ipv6CidrBlock\}$/;

/** 値の中の組み込み関数を解決する（擬似パラメータ、パラメータの Default、作るリソースのトークン）。 */
export function resolveValue(v: unknown, ctx: Ctx, where: string): unknown {
  if (typeof v === 'string') {
    const m = PUBLIC_SSM.exec(v);
    if (m) return TOKEN.ssm(m[1]);
    if (CERT_FIXTURE.test(v)) return TOKEN.cert('fixture');
    const cm = CERT_PLACEHOLDER.exec(v);
    if (cm) return TOKEN.cert(cm[1]);
    if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
    return v;
  }
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, ctx, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref !== 'string') throw new MapperError(`${where}: malformed Ref`);
    return refValue(v.Ref, ctx, where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    if (typeof id !== 'string' || typeof attr !== 'string') throw new MapperError(`${where}: malformed Fn::GetAtt`);
    return attValue(id, attr, ctx, where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAZs') return AZS;
  if (keys.length === 1 && keys[0] === 'Fn::Base64') {
    const s = resolveValue(v['Fn::Base64'], ctx, `${where}.Fn::Base64`);
    if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Base64 of a non-string`);
    if (s.includes('${cdkpf:')) throw new MapperError(`${where}: Fn::Base64 of a value known only at call time`);
    return Buffer.from(s, 'utf8').toString('base64');
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return resolveValue(v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      const [id, attr] = name.split('.');
      const x = attr === undefined ? refValue(id, ctx, where) : attValue(id, attr, ctx, where);
      if (typeof x !== 'string') throw new MapperError(`${where}: Fn::Sub variable \${${name}} is not a string`);
      return x;
    }), ctx, where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], ctx, `${where}.Fn::Join`);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string' && typeof p !== 'number') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return String(p); }).join(j[0]);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Select') {
    const s = v['Fn::Select'];
    if (!Array.isArray(s) || s.length !== 2) throw new MapperError(`${where}: malformed Fn::Select`);
    const i = Number(resolveValue(s[0], ctx, `${where}.Fn::Select[0]`));
    const list = resolveValue(s[1], ctx, `${where}.Fn::Select[1]`);
    if (!Array.isArray(list) || !Number.isInteger(i) || i < 0 || i >= list.length) throw new MapperError(`${where}: Fn::Select out of range`);
    return list[i];
  }
  if (keys.length === 1 && keys[0] === 'Fn::Cidr') {
    const c = v['Fn::Cidr'];
    if (!Array.isArray(c) || c.length !== 3) throw new MapperError(`${where}: malformed Fn::Cidr`);
    const block = resolveValue(c[0], ctx, `${where}.Fn::Cidr[0]`);
    const count = Number(c[1]);
    const hostBits = Number(c[2]);
    const m = typeof block === 'string' ? ATT_IPV6_RE.exec(block) : null;
    if (m && Number.isInteger(count) && count >= 1 && count <= 256 && hostBits === 64) {
      return Array.from({ length: count }, (_x, i) => TOKEN.cidr6(m[1], i, 128 - hostBits));
    }
    if (typeof block === 'string' && /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(block) && Number.isInteger(count) && count >= 1 && count <= 256 && Number.isInteger(hostBits)) {
      return ipv4Subnets(block, count, hostBits, where);
    }
    throw new MapperError(`${where}: Fn::Cidr of ${JSON.stringify(block)} is not supported`);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], ctx, `${where}.${k}`);
  return out;
}

function ipv4Subnets(block: string, count: number, hostBits: number, where: string): string[] {
  const [addr, lenS] = block.split('/');
  const base = addr.split('.').reduce((a, o) => a * 256 + Number(o), 0);
  const bits = 32 - hostBits;
  if (bits < Number(lenS) || bits > 32) throw new MapperError(`${where}: Fn::Cidr cannot cut ${block} into /${bits}`);
  const size = 2 ** hostBits;
  const ip = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');
  return Array.from({ length: count }, (_x, i) => `${ip(base + i * size)}/${bits}`);
}

/** IPv6 の CIDR（/56 など）を /bits に切った index 番目。 */
export function ipv6Subnet(block: string, index: number, bits: number): string {
  const [addr, lenS] = block.split('/');
  const len = Number(lenS);
  const halves = addr.split('::');
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  const groups = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  let n = groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g || '0', 16)), 0n);
  if (bits < len || index >= 2 ** (bits - len)) throw new MapperError(`cannot cut ${block} into /${bits} #${index}`);
  n |= BigInt(index) << BigInt(128 - bits);
  const out: string[] = [];
  for (let i = 7; i >= 0; i--) out.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16));
  return `${out.join(':')}/${bits}`;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/**
 * CloudFormation と API で名前が違う入れ子の項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。
 * 名前が同じ項目はそのまま通る（どちらの名前でも書けるようになるが、CloudFormation のスキーマ検証が先に断る）。
 * CloudFormation のレジストリスキーマ（aws-ec2-*.json）と SDK のモデル（client-ec2 3.1187.0）を 2026-12-13 に突き合わせた。
 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  CreditSpecificationRequest: { CPUCredits: 'CpuCredits' },
  InstanceNetworkInterfaceSpecification: { GroupSet: 'Groups' },
  CreateNetworkInterfaceRequest: { GroupSet: 'Groups' },
  CreateSecurityGroupRequest: { GroupDescription: 'Description' },
  CreateNetworkAclEntryRequest: { Icmp: 'IcmpTypeCode' },
  AssociateAddressRequest: { EIP: 'PublicIp' },
  RunInstancesRequest: { ElasticGpuSpecifications: 'ElasticGpuSpecification' },
};

const deref = (s: any): any => {
  let x = s;
  for (;;) {
    if (typeof x === 'function') { x = x(); continue; }
    if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') { x = x[0]; continue; }
    if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'number' && (isObj(x[1]) || typeof x[1] === 'number')) { x = x[0]; continue; }
    if (Array.isArray(x) && x[0] === 0 && typeof x[1] === 'string' && x.length === 5) { x = x[4]; continue; }
    return x;
  }
};

const schemaOf = (name: string): any => {
  const s = (ec2 as any)[`${name}$`];
  if (s === undefined) throw new Error(`no SDK schema ${name}`);
  return s;
};

const memberSchema = (request: string, member: string): any => {
  const s = deref(schemaOf(request));
  return s[5][s[4].indexOf(member)];
};

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string, allowTagSpecifications = false): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s === 0 || s === 21) {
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
  if (Array.isArray(s) && s[0] === 3) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const renames = RENAMES[s[2]] ?? {};
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const api = renames[k] ?? k;
      const i = names.indexOf(api);
      // TagSpecifications は CloudFormation では Tags（ClientVpnEndpoint と LaunchTemplate だけは同じ名前で書く）
      if (i < 0 || api === 'DryRun' || api === 'ClientToken' || (api === 'TagSpecifications' && !allowTagSpecifications && k === 'TagSpecifications' && /Request$/.test(s[2]) && /^(Create|Run|Allocate|Associate|Authorize)/.test(s[2]))) {
        throw new MapperError(`unhandled fields in ${where}: ${k}`);
      }
      if (api in out) throw new MapperError(`${where}: ${k} given twice`);
      out[api] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

// ---------------------------------------------------------------- mapping helpers

type P = Record<string, any>;

function only(o: P, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

function num(v: unknown, where: string): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}

function tagSpec(v: unknown, resourceType: string, where: string): { ResourceType: string; Tags: { Key: string; Value: string }[] }[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return [{
    ResourceType: resourceType,
    Tags: v.map((t, i) => {
      if (!isObj(t)) throw new MapperError(`${where}[${i}]: not an object`);
      only(t, ['Key', 'Value'], `${where}[${i}]`);
      return { Key: str(t.Key, `${where}[${i}].Key`), Value: str(t.Value, `${where}[${i}].Value`) };
    }),
  }];
}

function split(p: P, keys: readonly string[]): [P, P] {
  const a: P = {};
  const b: P = {};
  for (const [k, v] of Object.entries(p)) (keys.includes(k) ? a : b)[k] = v;
  return [a, b];
}

/**
 * 1 つの API 入力に写すタイプの表: request = SDK の入力構造体、tag = TagSpecifications の ResourceType、
 * after = 作成の後に別の呼び出しで送る項目、cfnOnly = 削除や更新のふるまいだけを決め作成の入力に無い項目（捨てる）。
 */
interface Spec { readonly request: string; readonly tag?: string; readonly after?: readonly string[]; readonly cfnOnly?: readonly string[]; readonly reject?: readonly string[] }
const SPECS: Readonly<Record<string, Spec>> = {
  [VPC]: { request: 'CreateVpcRequest', tag: 'vpc', after: ['EnableDnsSupport', 'EnableDnsHostnames'] },
  [VPC_CIDR]: { request: 'AssociateVpcCidrBlockRequest' },
  [SUBNET]: { request: 'CreateSubnetRequest', tag: 'subnet', after: ['AssignIpv6AddressOnCreation', 'MapPublicIpOnLaunch', 'EnableDns64', 'EnableLniAtDeviceIndex', 'PrivateDnsNameOptionsOnLaunch'] },
  [SG]: { request: 'CreateSecurityGroupRequest', tag: 'security-group', reject: ['SecurityGroupIngress', 'SecurityGroupEgress'] },
  [IGW]: { request: 'CreateInternetGatewayRequest', tag: 'internet-gateway' },
  [RTB]: { request: 'CreateRouteTableRequest', tag: 'route-table' },
  [ROUTE]: { request: 'CreateRouteRequest' },
  [NACL]: { request: 'CreateNetworkAclRequest', tag: 'network-acl' },
  [NACL_ENTRY]: { request: 'CreateNetworkAclEntryRequest' },
  [VOLUME]: { request: 'CreateVolumeRequest', tag: 'volume', after: ['AutoEnableIO'], reject: ['SourceVolumeId'] },
  [EIP]: { request: 'AllocateAddressRequest', tag: 'elastic-ip', after: ['InstanceId'], reject: ['TransferAddress'] },
  [EIP_ASSOC]: { request: 'AssociateAddressRequest' },
  [NATGW]: { request: 'CreateNatGatewayRequest', tag: 'natgateway', cfnOnly: ['MaxDrainDurationSeconds'] },
  [PL]: { request: 'CreateManagedPrefixListRequest', tag: 'prefix-list' },
  [ENI]: { request: 'CreateNetworkInterfaceRequest', tag: 'network-interface', after: ['SourceDestCheck'] },
  [SCR]: { request: 'CreateSubnetCidrReservationRequest' },
  [TGW_RTB]: { request: 'CreateTransitGatewayRouteTableRequest', tag: 'transit-gateway-route-table' },
  [TGW_ROUTE]: { request: 'CreateTransitGatewayRouteRequest' },
  [TGW_VPC_ATT]: { request: 'CreateTransitGatewayVpcAttachmentRequest', tag: 'transit-gateway-attachment', reject: ['AddSubnetIds', 'RemoveSubnetIds'] },
  [TGW_ATT]: { request: 'CreateTransitGatewayVpcAttachmentRequest', tag: 'transit-gateway-attachment' },
  [CGW]: { request: 'CreateCustomerGatewayRequest', tag: 'customer-gateway' },
  [VGW]: { request: 'CreateVpnGatewayRequest', tag: 'vpn-gateway' },
  [IEW]: { request: 'CreateInstanceEventWindowRequest', tag: 'instance-event-window' },
  [TMT]: { request: 'CreateTrafficMirrorTargetRequest', tag: 'traffic-mirror-target' },
  [SECNET]: { request: 'CreateSecondaryNetworkRequest', tag: 'secondary-network' },
  [CVPN_AUTH]: { request: 'AuthorizeClientVpnIngressRequest' },
};

/** 1 リソースの呼び出し: create（主の API 入力）と after（作成の後の呼び出しに使う項目、型は確かめ済み）。 */
export interface Call { readonly create: P; readonly after: P }

function bySpec(type: string, id: string, p: P): Call {
  const spec = SPECS[type];
  const w = `${id}.Properties`;
  for (const k of spec.reject ?? []) if (p[k] !== undefined) throw new MapperError(`${w}.${k}: not mapped in this family`);
  const [after, rest0] = split(p, spec.after ?? []);
  const [, rest1] = split(rest0, spec.cfnOnly ?? []);
  const [tagPart, rest] = split(rest1, ['Tags']);
  const create = toShape(rest, schemaOf(spec.request), w) as P;
  if (tagPart.Tags !== undefined) {
    if (!spec.tag) throw new MapperError(`${w}: Tags not mapped`);
    create.TagSpecifications = tagSpec(tagPart.Tags, spec.tag, `${w}.Tags`);
  }
  return { create, after: mapAfter(type, after, w) };
}

function mapAfter(type: string, a: P, w: string): P {
  const out: P = {};
  for (const [k, v] of Object.entries(a)) {
    if (type === SUBNET && k === 'PrivateDnsNameOptionsOnLaunch') {
      if (!isObj(v)) throw new MapperError(`${w}.${k}: not an object`);
      only(v, ['HostnameType', 'EnableResourceNameDnsARecord', 'EnableResourceNameDnsAAAARecord'], `${w}.${k}`);
      out[k] = {
        ...(v.HostnameType === undefined ? {} : { HostnameType: str(v.HostnameType, `${w}.${k}.HostnameType`) }),
        ...(v.EnableResourceNameDnsARecord === undefined ? {} : { EnableResourceNameDnsARecord: bool(v.EnableResourceNameDnsARecord, `${w}.${k}.EnableResourceNameDnsARecord`) }),
        ...(v.EnableResourceNameDnsAAAARecord === undefined ? {} : { EnableResourceNameDnsAAAARecord: bool(v.EnableResourceNameDnsAAAARecord, `${w}.${k}.EnableResourceNameDnsAAAARecord`) }),
      };
    } else if (k === 'EnableLniAtDeviceIndex') {
      out[k] = num(v, `${w}.${k}`);
    } else if (k === 'InstanceId') {
      out[k] = str(v, `${w}.${k}`);
    } else {
      out[k] = bool(v, `${w}.${k}`);
    }
  }
  return out;
}

// ---------------------------------------------------------------- per-type mappers

export function mapLaunchTemplate(id: string, p: P): Call {
  const w = `${id}.Properties`;
  only(p, ['LaunchTemplateName', 'LaunchTemplateData', 'VersionDescription', 'TagSpecifications'], w);
  if (p.LaunchTemplateData === undefined) throw new MapperError(`${w}: no LaunchTemplateData`);
  const create: P = {
    LaunchTemplateName: p.LaunchTemplateName === undefined ? TOKEN.name(id) : str(p.LaunchTemplateName, `${w}.LaunchTemplateName`),
    LaunchTemplateData: toShape(p.LaunchTemplateData, schemaOf('RequestLaunchTemplateData'), `${w}.LaunchTemplateData`),
  };
  if (p.VersionDescription !== undefined) create.VersionDescription = str(p.VersionDescription, `${w}.VersionDescription`);
  if (p.TagSpecifications !== undefined) {
    // LaunchTemplateTagSpecification（ResourceType + Tags）は API の TagSpecification と同じ形
    create.TagSpecifications = toShape(p.TagSpecifications, memberSchema('CreateLaunchTemplateRequest', 'TagSpecifications'), `${w}.TagSpecifications`);
  }
  return { create, after: {} };
}

/** AWS::EC2::Instance の CloudFormation だけの形（Placement の項目が最上位、Monitoring が真偽値など）を RunInstances に。 */
export function mapInstance(id: string, p0: P): Call {
  const w = `${id}.Properties`;
  const p = clone(p0);
  for (const k of ['SsmAssociations', 'PropagateTagsToVolumeOnCreation', 'Affinity', 'HostId', 'AdditionalInfo']) {
    if (k === 'PropagateTagsToVolumeOnCreation' && p[k] !== undefined) { bool(p[k], `${w}.${k}`); delete p[k]; continue; }
    if (k === 'AdditionalInfo' && p[k] !== undefined) continue;
    if (p[k] !== undefined && k !== 'Affinity' && k !== 'HostId') throw new MapperError(`${w}.${k}: not mapped in this family`);
  }
  const after: P = {};
  if (p.SourceDestCheck !== undefined) { after.SourceDestCheck = bool(p.SourceDestCheck, `${w}.SourceDestCheck`); delete p.SourceDestCheck; }
  if (p.Volumes !== undefined) {
    if (!Array.isArray(p.Volumes)) throw new MapperError(`${w}.Volumes: not a list`);
    after.Volumes = p.Volumes.map((v: unknown, i: number) => {
      if (!isObj(v)) throw new MapperError(`${w}.Volumes[${i}]: not an object`);
      only(v, ['Device', 'VolumeId'], `${w}.Volumes[${i}]`);
      return { Device: str(v.Device, `${w}.Volumes[${i}].Device`), VolumeId: str(v.VolumeId, `${w}.Volumes[${i}].VolumeId`) };
    });
    delete p.Volumes;
  }
  const placement: P = {};
  for (const [cfn, api] of [['AvailabilityZone', 'AvailabilityZone'], ['Affinity', 'Affinity'], ['HostId', 'HostId'], ['HostResourceGroupArn', 'HostResourceGroupArn'],
    ['PlacementGroupName', 'GroupName'], ['Tenancy', 'Tenancy']] as const) {
    if (p[cfn] !== undefined) { placement[api] = p[cfn]; delete p[cfn]; }
  }
  if (Object.keys(placement).length) p.Placement = placement;
  if (p.Monitoring !== undefined) p.Monitoring = { Enabled: bool(p.Monitoring, `${w}.Monitoring`) };
  if (p.IamInstanceProfile !== undefined) {
    const s = str(p.IamInstanceProfile, `${w}.IamInstanceProfile`);
    p.IamInstanceProfile = s.startsWith('arn:') ? { Arn: s } : { Name: s };
  }
  if (Array.isArray(p.BlockDeviceMappings)) {
    p.BlockDeviceMappings = p.BlockDeviceMappings.map((b: unknown, i: number) => {
      if (!isObj(b)) throw new MapperError(`${w}.BlockDeviceMappings[${i}]: not an object`);
      if (b.NoDevice === undefined) return b;
      if (!isObj(b.NoDevice) || Object.keys(b.NoDevice).length) throw new MapperError(`${w}.BlockDeviceMappings[${i}].NoDevice: not an empty object`);
      return { ...b, NoDevice: '' };
    });
  }
  const [tagPart, rest] = split(p, ['Tags']);
  const create: P = { MinCount: 1, MaxCount: 1, ...(toShape(rest, schemaOf('RunInstancesRequest'), w) as P) };
  if (tagPart.Tags !== undefined) create.TagSpecifications = tagSpec(tagPart.Tags, 'instance', `${w}.Tags`);
  return { create, after };
}

export function mapVpcEndpoint(id: string, p0: P): Call {
  const w = `${id}.Properties`;
  const p = clone(p0);
  if (isObj(p.PolicyDocument)) p.PolicyDocument = JSON.stringify(p.PolicyDocument);
  if (isObj(p.DnsOptions) && p.DnsOptions.PrivateDnsOnlyForInboundResolverEndpoint !== undefined) {
    // CloudFormation は列挙（OnlyInboundResolver / AllResolvers / NotSpecified）、API は真偽値
    const v = p.DnsOptions.PrivateDnsOnlyForInboundResolverEndpoint;
    const map: Record<string, boolean | undefined> = { OnlyInboundResolver: true, AllResolvers: false, NotSpecified: undefined };
    if (typeof v !== 'string' || !(v in map)) throw new MapperError(`${w}.DnsOptions.PrivateDnsOnlyForInboundResolverEndpoint: ${JSON.stringify(v)} is not mapped`);
    if (map[v] === undefined) delete p.DnsOptions.PrivateDnsOnlyForInboundResolverEndpoint; else p.DnsOptions.PrivateDnsOnlyForInboundResolverEndpoint = map[v];
  }
  // CloudFormation の既定は false（API はインターフェイス エンドポイントで true が既定）。ハンドラーは false を送る
  if (p.VpcEndpointType === 'Interface' && p.PrivateDnsEnabled === undefined) p.PrivateDnsEnabled = false;
  const [tagPart, rest] = split(p, ['Tags']);
  const create = toShape(rest, schemaOf('CreateVpcEndpointRequest'), w) as P;
  if (tagPart.Tags !== undefined) create.TagSpecifications = tagSpec(tagPart.Tags, 'vpc-endpoint', `${w}.Tags`);
  return { create, after: {} };
}

export function mapPlacementGroup(id: string, p: P): Call {
  const w = `${id}.Properties`;
  const [tagPart, rest] = split(p, ['Tags']);
  const create: P = { GroupName: TOKEN.name(id), ...(toShape(rest, schemaOf('CreatePlacementGroupRequest'), w) as P) };
  if (rest.GroupName !== undefined) throw new MapperError(`unhandled fields in ${w}: GroupName`);
  if (tagPart.Tags !== undefined) create.TagSpecifications = tagSpec(tagPart.Tags, 'placement-group', `${w}.Tags`);
  return { create, after: {} };
}

const DHCP_KEYS: Readonly<Record<string, string>> = {
  DomainName: 'domain-name',
  DomainNameServers: 'domain-name-servers',
  NtpServers: 'ntp-servers',
  NetbiosNameServers: 'netbios-name-servers',
  NetbiosNodeType: 'netbios-node-type',
  Ipv6AddressPreferredLeaseTime: 'ipv6-address-preferred-lease-time',
};

export function mapDhcpOptions(id: string, p: P): Call {
  const w = `${id}.Properties`;
  only(p, [...Object.keys(DHCP_KEYS), 'Tags'], w);
  const DhcpConfigurations: { Key: string; Values: string[] }[] = [];
  for (const [k, key] of Object.entries(DHCP_KEYS)) {
    const v = p[k];
    if (v === undefined) continue;
    const values = Array.isArray(v) ? v.map((x, i) => str(x, `${w}.${k}[${i}]`)) : [str(v, `${w}.${k}`)];
    DhcpConfigurations.push({ Key: key, Values: values });
  }
  const create: P = { DhcpConfigurations };
  if (p.Tags !== undefined) create.TagSpecifications = tagSpec(p.Tags, 'dhcp-options', `${w}.Tags`);
  return { create, after: {} };
}

export function mapKeyPair(id: string, p: P): Call {
  const w = `${id}.Properties`;
  only(p, ['KeyName', 'KeyType', 'KeyFormat', 'PublicKeyMaterial', 'Tags'], w);
  const create: P = { KeyName: str(p.KeyName, `${w}.KeyName`) };
  if (p.PublicKeyMaterial !== undefined) {
    // ImportKeyPair には KeyType / KeyFormat が無い（CloudFormation のハンドラーも送らない）
    create.PublicKeyMaterial = str(p.PublicKeyMaterial, `${w}.PublicKeyMaterial`);
  } else {
    if (p.KeyType !== undefined) create.KeyType = str(p.KeyType, `${w}.KeyType`);
    if (p.KeyFormat !== undefined) create.KeyFormat = str(p.KeyFormat, `${w}.KeyFormat`);
  }
  if (p.Tags !== undefined) create.TagSpecifications = tagSpec(p.Tags, 'key-pair', `${w}.Tags`);
  return { create, after: {} };
}

export function mapFlowLog(id: string, p: P): Call {
  const w = `${id}.Properties`;
  only(p, ['ResourceId', 'ResourceType', 'TrafficType', 'LogDestinationType', 'LogDestination', 'LogGroupName', 'DeliverLogsPermissionArn',
    'DeliverCrossAccountRole', 'LogFormat', 'MaxAggregationInterval', 'DestinationOptions', 'Tags'], w);
  const [tagPart, rest0] = split(p, ['Tags']);
  const rest: P = { ...rest0 };
  if (rest.ResourceId !== undefined) { rest.ResourceIds = [rest.ResourceId]; delete rest.ResourceId; }
  const create = toShape(rest, schemaOf('CreateFlowLogsRequest'), w) as P;
  if (tagPart.Tags !== undefined) create.TagSpecifications = tagSpec(tagPart.Tags, 'vpc-flow-log', `${w}.Tags`);
  return { create, after: {} };
}

const TGW_OPTIONS = ['AmazonSideAsn', 'AutoAcceptSharedAttachments', 'DefaultRouteTableAssociation', 'DefaultRouteTablePropagation', 'DnsSupport',
  'MulticastSupport', 'VpnEcmpSupport', 'TransitGatewayCidrBlocks', 'SecurityGroupReferencingSupport', 'EncryptionSupport'];

export function mapTransitGateway(id: string, p: P): Call {
  const w = `${id}.Properties`;
  only(p, ['Description', 'Tags', ...TGW_OPTIONS, 'AssociationDefaultRouteTableId', 'PropagationDefaultRouteTableId'], w);
  for (const k of ['AssociationDefaultRouteTableId', 'PropagationDefaultRouteTableId']) {
    if (p[k] !== undefined) throw new MapperError(`${w}.${k}: update-only in CloudFormation, not mapped`);
  }
  const [opts, rest] = split(p, TGW_OPTIONS);
  const create: P = {};
  if (rest.Description !== undefined) create.Description = str(rest.Description, `${w}.Description`);
  if (Object.keys(opts).length) create.Options = toShape(opts, schemaOf('TransitGatewayRequestOptions'), w);
  if (rest.Tags !== undefined) create.TagSpecifications = tagSpec(rest.Tags, 'transit-gateway', `${w}.Tags`);
  return { create, after: {} };
}

const VPN_OPTIONS: Readonly<Record<string, string>> = {
  StaticRoutesOnly: 'StaticRoutesOnly',
  EnableAcceleration: 'EnableAcceleration',
  LocalIpv4NetworkCidr: 'LocalIpv4NetworkCidr',
  LocalIpv6NetworkCidr: 'LocalIpv6NetworkCidr',
  RemoteIpv4NetworkCidr: 'RemoteIpv4NetworkCidr',
  RemoteIpv6NetworkCidr: 'RemoteIpv6NetworkCidr',
  OutsideIpAddressType: 'OutsideIpAddressType',
  TransportTransitGatewayAttachmentId: 'TransportTransitGatewayAttachmentId',
  TunnelInsideIpVersion: 'TunnelInsideIpVersion',
  VpnTunnelOptionsSpecifications: 'TunnelOptions',
};

export function mapVpnConnection(id: string, p: P): Call {
  const w = `${id}.Properties`;
  only(p, ['CustomerGatewayId', 'Type', 'VpnGatewayId', 'TransitGatewayId', 'Tags', 'PreSharedKeyStorage', ...Object.keys(VPN_OPTIONS)], w);
  const create: P = { CustomerGatewayId: str(p.CustomerGatewayId, `${w}.CustomerGatewayId`), Type: str(p.Type, `${w}.Type`) };
  if (p.VpnGatewayId !== undefined) create.VpnGatewayId = str(p.VpnGatewayId, `${w}.VpnGatewayId`);
  if (p.TransitGatewayId !== undefined) create.TransitGatewayId = str(p.TransitGatewayId, `${w}.TransitGatewayId`);
  if (p.PreSharedKeyStorage !== undefined) create.PreSharedKeyStorage = str(p.PreSharedKeyStorage, `${w}.PreSharedKeyStorage`);
  const opts: P = {};
  for (const [cfn, api] of Object.entries(VPN_OPTIONS)) if (p[cfn] !== undefined) opts[api] = p[cfn];
  if (Object.keys(opts).length) create.Options = toShape(opts, schemaOf('VpnConnectionOptionsSpecification'), `${w}`);
  if (p.Tags !== undefined) create.TagSpecifications = tagSpec(p.Tags, 'vpn-connection', `${w}.Tags`);
  return { create, after: {} };
}

export function mapGatewayAttachment(id: string, p: P): Call {
  const w = `${id}.Properties`;
  only(p, ['VpcId', 'InternetGatewayId', 'VpnGatewayId'], w);
  const create: P = { VpcId: str(p.VpcId, `${w}.VpcId`) };
  if (p.InternetGatewayId !== undefined) create.InternetGatewayId = str(p.InternetGatewayId, `${w}.InternetGatewayId`);
  if (p.VpnGatewayId !== undefined) create.VpnGatewayId = str(p.VpnGatewayId, `${w}.VpnGatewayId`);
  return { create, after: {} };
}

export function mapSecurityGroup(id: string, p: P): Call {
  const c = bySpec(SG, id, p);
  if (c.create.GroupName === undefined) c.create.GroupName = TOKEN.name(id);
  if (c.create.Description === undefined) throw new MapperError(`${id}.Properties: no GroupDescription`);
  return c;
}

function mapStandIn(type: string, id: string, p: P): Call {
  const w = `${id}.Properties`;
  if (type === BUCKET) {
    only(p, [], w);
    return { create: { Bucket: TOKEN.name(id) }, after: {} };
  }
  only(p, ['LogGroupName', 'RetentionInDays'], w);
  return {
    create: { logGroupName: p.LogGroupName === undefined ? TOKEN.name(id) : str(p.LogGroupName, `${w}.LogGroupName`) },
    after: p.RetentionInDays === undefined ? {} : { RetentionInDays: num(p.RetentionInDays, `${w}.RetentionInDays`) },
  };
}

export function mapResource(type: string, id: string, p: P): Call {
  switch (type) {
    case LT: return mapLaunchTemplate(id, p);
    case INSTANCE: return mapInstance(id, p);
    case VPCE: return mapVpcEndpoint(id, p);
    case PG: return mapPlacementGroup(id, p);
    case DHCP: return mapDhcpOptions(id, p);
    case KEY: return mapKeyPair(id, p);
    case FLOW: return mapFlowLog(id, p);
    case TGW: return mapTransitGateway(id, p);
    case VPN: return mapVpnConnection(id, p);
    case GW_ATTACH: return mapGatewayAttachment(id, p);
    case SG: return mapSecurityGroup(id, p);
    case CVPN: {
      // TagSpecifications は CloudFormation でも API と同じ形（ResourceType + Tags）
      return { create: toShape(p, schemaOf('CreateClientVpnEndpointRequest'), `${id}.Properties`, true) as P, after: {} };
    }
    case BUCKET: case LOG_GROUP: return mapStandIn(type, id, p);
    case NACL_ENTRY: {
      // CloudFormation の Egress の既定は false（API では必須。Egress を書かない入口の規則はデプロイできる、pf-ec2-nacl-rule-number-unique の実測）
      const c = bySpec(type, id, p);
      if (c.create.Egress === undefined) c.create.Egress = false;
      return c;
    }
    default:
      if (SPECS[type]) return bySpec(type, id, p);
      throw new MapperError(`${id}: resource type ${type} is not mapped`);
  }
}

// ---------------------------------------------------------------- template -> plan

export interface Step { readonly id: string; readonly type: string; readonly call: Call; readonly deps: string[] }
export interface Ec2ApiInput {
  readonly steps: Step[];
  /** テンプレートにリテラルで書かれた VPC / サブネット / ルートテーブル / SG の Id（呼び出しの前に代役を作る）。 */
  readonly literals: string[];
}

/** リテラルの Id をトークンに替える（Id の形の文字列だけ）。 */
function literalTokens(v: unknown, found: Set<string>): unknown {
  if (typeof v === 'string') {
    if (!LITERAL_ID_RE.test(v)) return v;
    found.add(v);
    return TOKEN.lit(v);
  }
  if (Array.isArray(v)) return v.map((x) => literalTokens(x, found));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, literalTokens(x, found)]));
  return v;
}

const DEP_RE = /\$\{cdkpf:(?:ref|att|cidr6):([^.}]+)/g;

export function toApiInput(template: any): Ec2ApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata', 'Parameters'], 'template');
  const res: Resources = template.Resources;
  const ctx: Ctx = { res, params: isObj(template.Parameters) ? template.Parameters : {} };
  const steps: Step[] = [];
  const literals = new Set<string>();
  for (const id of Object.keys(res).sort()) {
    const r = res[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, TOP_FIELDS, id);
    const type = String(r.Type);
    if (!ORDER.includes(type)) throw new MapperError(`${id}: resource type ${type} is not mapped`);
    const raw = r.Properties === undefined ? {} : r.Properties;
    if (!isObj(raw)) throw new MapperError(`${id}.Properties: not an object`);
    const p = resolveValue(raw, ctx, `${id}.Properties`) as P;
    const call = literalTokens(mapResource(type, id, p), literals) as Call;
    const deps = new Set<string>();
    for (const m of JSON.stringify(call).matchAll(DEP_RE)) deps.add(m[1]);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    for (const d of dependsOn) {
      if (typeof d !== 'string' || res[d] === undefined) throw new MapperError(`${id}.DependsOn: ${JSON.stringify(d)} is not a resource`);
      deps.add(d);
    }
    // VPC の IPv6 ブロックはその VPC の VPCCidrBlock が作られてから決まる
    for (const m of JSON.stringify(call).matchAll(/\$\{cdkpf:(?:att:([^.}]+)\.Ipv6CidrBlock|cidr6:([^.}]+)\.)/g)) {
      const vpc = m[1] ?? m[2];
      for (const [cid, cr] of Object.entries(res)) if (cr?.Type === VPC_CIDR && JSON.stringify(cr.Properties?.VpcId) === JSON.stringify({ Ref: vpc })) deps.add(cid);
    }
    deps.delete(id);
    steps.push({ id, type, call, deps: [...deps].sort() });
  }
  if (!steps.some((s) => !STAND_INS.includes(s.type))) throw new MapperError('no AWS::EC2 resource');
  // 参照の順（同じ深さはタイプの下地の順、論理 ID 順）
  const done: Step[] = [];
  const left = [...steps].sort((a, b) => ORDER.indexOf(a.type) - ORDER.indexOf(b.type) || a.id.localeCompare(b.id));
  while (left.length) {
    const i = left.findIndex((s) => s.deps.every((d) => done.some((x) => x.id === d)));
    if (i < 0) throw new MapperError(`reference cycle among ${left.map((s) => s.id).join(', ')}`);
    done.push(left.splice(i, 1)[0]);
  }
  return { steps: done, literals: [...literals].sort() };
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, values: Record<string, string>, names: Record<string, string>): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m, kind: string, body: string) => {
    if (kind === 'cidr6') {
      const [vpc, index, bits] = body.split('.');
      const block = values[TOKEN.att(vpc, 'Ipv6CidrBlock')];
      if (block === undefined) throw new MapperError(`unresolved ${m}`);
      return ipv6Subnet(block, Number(index), Number(bits));
    }
    const x = values[m];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  const walk = (x: any): any => {
    if (typeof x === 'string') return names[x] ?? x;
    if (Array.isArray(x)) return x.map(walk);
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
    return x;
  };
  return walk(JSON.parse(s));
}

// ---------------------------------------------------------------- emulator call

interface Clients {
  readonly ec2: ec2.EC2Client; readonly s3: S3Client; readonly logs: CloudWatchLogsClient; readonly ssm: SSMClient; readonly acm: ACMClient;
  readonly ssmCache: Map<string, string>; readonly certs: Map<string, Promise<string>>;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    const host = new URL(conn.endpoint).hostname;
    c = {
      ec2: new ec2.EC2Client(cfg), s3: new S3Client({ ...cfg, forcePathStyle: true }), logs: new CloudWatchLogsClient(cfg), ssm: new SSMClient(cfg),
      acm: new ACMClient(cfg), ssmCache: new Map(), certs: new Map(),
    };
    for (const x of [c.ec2, c.s3, c.logs, c.ssm, c.acm]) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

/** 自己署名証明書（openssl で作る）。 */
function selfSigned(): { cert: Buffer; key: Buffer } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cdkpf-ec2-cert-'));
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem'),
      '-days', '30', '-subj', '/CN=cdkpf.example.com'], { stdio: 'ignore' });
    return { cert: fs.readFileSync(path.join(dir, 'c.pem')), key: fs.readFileSync(path.join(dir, 'k.pem')) };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** 証明書の代役を接続ごと・キーごとに 1 度だけ取り込む。 */
function certificate(c: Clients, key: string): Promise<string> {
  let p = c.certs.get(key);
  if (!p) {
    p = (async () => {
      const pem = selfSigned();
      return (await c.acm.send(new ImportCertificateCommand({ Certificate: pem.cert, PrivateKey: pem.key }))).CertificateArn!;
    })().catch((e) => { c.certs.delete(key); throw e; });
    c.certs.set(key, p);
  }
  return p;
}

const notFound = (e: any) => /NotFound|does not exist|Malformed/i.test(String(serviceError(e)?.code ?? '') + ' ' + String(serviceError(e)?.message ?? ''));

/** 遷移中でなくなるまで待つ。 */
async function settle(get: () => Promise<string | undefined>, transitional = /^(pending|creating|modifying|associating|in-progress|create-in-progress|PendingAcceptance)$/i): Promise<string | undefined> {
  let s: string | undefined;
  for (let i = 0; i < 160; i++) {
    s = await get();
    if (s === undefined || !transitional.test(s)) return s;
    await sleep(250);
  }
  return s;
}

/** 消えるまで待つ（state が deleted / terminated か、Describe が NotFound / 空）。 */
async function gone(get: () => Promise<string | undefined>, done = /^(deleted|terminated|detached|failed)$/i): Promise<void> {
  for (let i = 0; i < 160; i++) {
    try {
      const s = await get();
      if (s === undefined || done.test(s)) return;
    } catch (e) {
      if (notFound(e)) return;
      throw e;
    }
    await sleep(250);
  }
}

class Rejected extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}

type Cleanup = () => Promise<unknown>;

interface Created { readonly ref: string; readonly atts: Record<string, string | undefined>; readonly key: string }

/** 1 リソースを作る（作成の後の呼び出しも）。cleanup に消す手順を積む。拒否は SDK の例外か Rejected を投げる。 */
async function create(c: Clients, s: Step, sent: Call, values: Record<string, string>, cleanup: Cleanup[]): Promise<Created> {
  const e = c.ec2;
  const x: any = sent.create;
  const a: any = sent.after;
  switch (s.type) {
    case VPC: {
      const v = (await e.send(new ec2.CreateVpcCommand(x))).Vpc!;
      cleanup.push(() => e.send(new ec2.DeleteVpcCommand({ VpcId: v.VpcId })));
      for (const k of ['EnableDnsSupport', 'EnableDnsHostnames']) {
        if (a[k] !== undefined) await e.send(new ec2.ModifyVpcAttributeCommand({ VpcId: v.VpcId, [k]: { Value: a[k] } }));
      }
      const sg = (await e.send(new ec2.DescribeSecurityGroupsCommand({ Filters: [{ Name: 'vpc-id', Values: [v.VpcId!] }, { Name: 'group-name', Values: ['default'] }] }))).SecurityGroups?.[0]?.GroupId;
      const acl = (await e.send(new ec2.DescribeNetworkAclsCommand({ Filters: [{ Name: 'vpc-id', Values: [v.VpcId!] }, { Name: 'default', Values: ['true'] }] }))).NetworkAcls?.[0]?.NetworkAclId;
      return { ref: v.VpcId!, key: v.VpcId!, atts: { VpcId: v.VpcId, CidrBlock: v.CidrBlock, DefaultSecurityGroup: sg, DefaultNetworkAcl: acl } };
    }
    case VPC_CIDR: {
      const r = await e.send(new ec2.AssociateVpcCidrBlockCommand(x));
      const assoc = r.Ipv6CidrBlockAssociation ?? r.CidrBlockAssociation;
      cleanup.push(() => e.send(new ec2.DisassociateVpcCidrBlockCommand({ AssociationId: assoc?.AssociationId })));
      let block = r.Ipv6CidrBlockAssociation?.Ipv6CidrBlock;
      if (r.Ipv6CidrBlockAssociation && !block) {
        // Amazon 提供の /56 は関連付けの後で決まることがある
        for (let i = 0; i < 40 && !block; i++) {
          const v = (await e.send(new ec2.DescribeVpcsCommand({ VpcIds: [x.VpcId] }))).Vpcs?.[0];
          block = v?.Ipv6CidrBlockAssociationSet?.find((y) => y.AssociationId === assoc?.AssociationId)?.Ipv6CidrBlock;
          if (!block) await sleep(250);
        }
      }
      const vpcRef = Object.entries(values).find(([k, v]) => v === x.VpcId && k.startsWith('${cdkpf:ref:'));
      if (vpcRef && block) values[TOKEN.att(vpcRef[0].slice('${cdkpf:ref:'.length, -1), 'Ipv6CidrBlock')] = block;
      return { ref: assoc?.AssociationId ?? `cdkpf-${s.id}`, key: assoc?.AssociationId ?? '', atts: { Id: assoc?.AssociationId, Ipv6CidrBlock: block } };
    }
    case SUBNET: {
      const sn = (await e.send(new ec2.CreateSubnetCommand(x))).Subnet!;
      cleanup.push(() => e.send(new ec2.DeleteSubnetCommand({ SubnetId: sn.SubnetId })));
      for (const k of ['AssignIpv6AddressOnCreation', 'MapPublicIpOnLaunch', 'EnableDns64']) {
        if (a[k] !== undefined) await e.send(new ec2.ModifySubnetAttributeCommand({ SubnetId: sn.SubnetId, [k]: { Value: a[k] } }));
      }
      if (a.EnableLniAtDeviceIndex !== undefined) await e.send(new ec2.ModifySubnetAttributeCommand({ SubnetId: sn.SubnetId, EnableLniAtDeviceIndex: a.EnableLniAtDeviceIndex }));
      if (a.PrivateDnsNameOptionsOnLaunch) {
        const o = a.PrivateDnsNameOptionsOnLaunch;
        if (o.HostnameType !== undefined) await e.send(new ec2.ModifySubnetAttributeCommand({ SubnetId: sn.SubnetId, PrivateDnsHostnameTypeOnLaunch: o.HostnameType }));
        if (o.EnableResourceNameDnsARecord !== undefined) await e.send(new ec2.ModifySubnetAttributeCommand({ SubnetId: sn.SubnetId, EnableResourceNameDnsARecordOnLaunch: { Value: o.EnableResourceNameDnsARecord } }));
        if (o.EnableResourceNameDnsAAAARecord !== undefined) await e.send(new ec2.ModifySubnetAttributeCommand({ SubnetId: sn.SubnetId, EnableResourceNameDnsAAAARecordOnLaunch: { Value: o.EnableResourceNameDnsAAAARecord } }));
      }
      return { ref: sn.SubnetId!, key: sn.SubnetId!, atts: { SubnetId: sn.SubnetId, VpcId: sn.VpcId, AvailabilityZone: sn.AvailabilityZone, AvailabilityZoneId: sn.AvailabilityZoneId, CidrBlock: sn.CidrBlock } };
    }
    case SG: {
      const g = await e.send(new ec2.CreateSecurityGroupCommand(x));
      cleanup.push(() => e.send(new ec2.DeleteSecurityGroupCommand({ GroupId: g.GroupId })));
      return { ref: g.GroupId!, key: g.GroupId!, atts: { GroupId: g.GroupId, VpcId: x.VpcId } };
    }
    case IGW: {
      const g = (await e.send(new ec2.CreateInternetGatewayCommand(x))).InternetGateway!;
      cleanup.push(() => e.send(new ec2.DeleteInternetGatewayCommand({ InternetGatewayId: g.InternetGatewayId })));
      return { ref: g.InternetGatewayId!, key: g.InternetGatewayId!, atts: { InternetGatewayId: g.InternetGatewayId } };
    }
    case GW_ATTACH: {
      if (x.InternetGatewayId !== undefined) {
        await e.send(new ec2.AttachInternetGatewayCommand({ VpcId: x.VpcId, InternetGatewayId: x.InternetGatewayId }));
        cleanup.push(() => e.send(new ec2.DetachInternetGatewayCommand({ VpcId: x.VpcId, InternetGatewayId: x.InternetGatewayId })));
      }
      if (x.VpnGatewayId !== undefined) {
        await e.send(new ec2.AttachVpnGatewayCommand({ VpcId: x.VpcId, VpnGatewayId: x.VpnGatewayId }));
        cleanup.push(() => e.send(new ec2.DetachVpnGatewayCommand({ VpcId: x.VpcId, VpnGatewayId: x.VpnGatewayId })));
      }
      if (x.InternetGatewayId === undefined && x.VpnGatewayId === undefined) throw new Rejected('ValidationError', 'VPCGatewayAttachment: neither InternetGatewayId nor VpnGatewayId');
      return { ref: `cdkpf-${s.id}`, key: '', atts: {} };
    }
    case RTB: {
      const t = (await e.send(new ec2.CreateRouteTableCommand(x))).RouteTable!;
      cleanup.push(() => e.send(new ec2.DeleteRouteTableCommand({ RouteTableId: t.RouteTableId })));
      return { ref: t.RouteTableId!, key: t.RouteTableId!, atts: { RouteTableId: t.RouteTableId } };
    }
    case ROUTE: {
      await e.send(new ec2.CreateRouteCommand(x));
      cleanup.push(() => e.send(new ec2.DeleteRouteCommand({ RouteTableId: x.RouteTableId, DestinationCidrBlock: x.DestinationCidrBlock, DestinationIpv6CidrBlock: x.DestinationIpv6CidrBlock, DestinationPrefixListId: x.DestinationPrefixListId })));
      return { ref: `cdkpf-${s.id}`, key: '', atts: {} };
    }
    case NACL: {
      const n = (await e.send(new ec2.CreateNetworkAclCommand(x))).NetworkAcl!;
      cleanup.push(() => e.send(new ec2.DeleteNetworkAclCommand({ NetworkAclId: n.NetworkAclId })));
      return { ref: n.NetworkAclId!, key: n.NetworkAclId!, atts: { Id: n.NetworkAclId } };
    }
    case NACL_ENTRY: {
      await e.send(new ec2.CreateNetworkAclEntryCommand(x));
      cleanup.push(() => e.send(new ec2.DeleteNetworkAclEntryCommand({ NetworkAclId: x.NetworkAclId, RuleNumber: x.RuleNumber, Egress: x.Egress ?? false })));
      return { ref: `cdkpf-${s.id}`, key: '', atts: { Id: `cdkpf-${s.id}` } };
    }
    case VOLUME: {
      const v = await e.send(new ec2.CreateVolumeCommand(x));
      cleanup.push(async () => {
        await e.send(new ec2.DeleteVolumeCommand({ VolumeId: v.VolumeId }));
        await gone(async () => (await e.send(new ec2.DescribeVolumesCommand({ VolumeIds: [v.VolumeId!] }))).Volumes?.[0]?.State);
      });
      const st = await settle(async () => (await e.send(new ec2.DescribeVolumesCommand({ VolumeIds: [v.VolumeId!] }))).Volumes?.[0]?.State);
      if (st === 'error') throw new Rejected('VolumeError', `volume ${s.id} is in state error`);
      if (a.AutoEnableIO !== undefined) await e.send(new ec2.ModifyVolumeAttributeCommand({ VolumeId: v.VolumeId, AutoEnableIO: { Value: a.AutoEnableIO } }));
      return { ref: v.VolumeId!, key: v.VolumeId!, atts: { VolumeId: v.VolumeId } };
    }
    case LT: {
      const t = (await e.send(new ec2.CreateLaunchTemplateCommand(x))).LaunchTemplate!;
      cleanup.push(() => e.send(new ec2.DeleteLaunchTemplateCommand({ LaunchTemplateId: t.LaunchTemplateId })));
      return {
        ref: t.LaunchTemplateId!, key: t.LaunchTemplateId!,
        atts: { LaunchTemplateId: t.LaunchTemplateId, LatestVersionNumber: String(t.LatestVersionNumber ?? 1), DefaultVersionNumber: String(t.DefaultVersionNumber ?? 1) },
      };
    }
    case INSTANCE: {
      const i = (await e.send(new ec2.RunInstancesCommand(x))).Instances![0];
      const iid = i.InstanceId!;
      cleanup.push(async () => {
        await e.send(new ec2.TerminateInstancesCommand({ InstanceIds: [iid] }));
        await gone(async () => (await e.send(new ec2.DescribeInstancesCommand({ InstanceIds: [iid] }))).Reservations?.[0]?.Instances?.[0]?.State?.Name);
      });
      const st = await settle(async () => (await e.send(new ec2.DescribeInstancesCommand({ InstanceIds: [iid] }))).Reservations?.[0]?.Instances?.[0]?.State?.Name);
      if (st !== 'running') {
        const d = (await e.send(new ec2.DescribeInstancesCommand({ InstanceIds: [iid] }))).Reservations?.[0]?.Instances?.[0];
        throw new Rejected('InstanceNotRunning', `instance ${s.id} is ${st}: ${d?.StateReason?.Message ?? ''}`);
      }
      if (a.SourceDestCheck !== undefined) await e.send(new ec2.ModifyInstanceAttributeCommand({ InstanceId: iid, SourceDestCheck: { Value: a.SourceDestCheck } }));
      for (const v of a.Volumes ?? []) await e.send(new ec2.AttachVolumeCommand({ InstanceId: iid, Device: v.Device, VolumeId: v.VolumeId }));
      const d = (await e.send(new ec2.DescribeInstancesCommand({ InstanceIds: [iid] }))).Reservations?.[0]?.Instances?.[0] ?? i;
      return {
        ref: iid, key: iid,
        atts: { InstanceId: iid, AvailabilityZone: d.Placement?.AvailabilityZone, PrivateIp: d.PrivateIpAddress, PrivateDnsName: d.PrivateDnsName, PublicIp: d.PublicIpAddress, PublicDnsName: d.PublicDnsName, VpcId: d.VpcId },
      };
    }
    case EIP: {
      const r = await e.send(new ec2.AllocateAddressCommand(x));
      cleanup.push(() => e.send(new ec2.ReleaseAddressCommand(r.AllocationId ? { AllocationId: r.AllocationId } : { PublicIp: r.PublicIp })));
      if (a.InstanceId !== undefined) {
        const as = await e.send(new ec2.AssociateAddressCommand({ AllocationId: r.AllocationId, InstanceId: a.InstanceId }));
        cleanup.push(() => e.send(new ec2.DisassociateAddressCommand({ AssociationId: as.AssociationId })));
      }
      return { ref: r.PublicIp!, key: r.AllocationId ?? r.PublicIp!, atts: { AllocationId: r.AllocationId, PublicIp: r.PublicIp } };
    }
    case EIP_ASSOC: {
      const r = await e.send(new ec2.AssociateAddressCommand(x));
      cleanup.push(() => e.send(new ec2.DisassociateAddressCommand({ AssociationId: r.AssociationId })));
      return { ref: r.AssociationId ?? `cdkpf-${s.id}`, key: '', atts: { Id: r.AssociationId } };
    }
    case NATGW: {
      const n = (await e.send(new ec2.CreateNatGatewayCommand(x))).NatGateway!;
      const nid = n.NatGatewayId!;
      cleanup.push(async () => {
        await e.send(new ec2.DeleteNatGatewayCommand({ NatGatewayId: nid }));
        await gone(async () => (await e.send(new ec2.DescribeNatGatewaysCommand({ NatGatewayIds: [nid] }))).NatGateways?.[0]?.State);
      });
      const st = await settle(async () => (await e.send(new ec2.DescribeNatGatewaysCommand({ NatGatewayIds: [nid] }))).NatGateways?.[0]?.State);
      if (st !== 'available') {
        const d = (await e.send(new ec2.DescribeNatGatewaysCommand({ NatGatewayIds: [nid] }))).NatGateways?.[0];
        throw new Rejected(d?.FailureCode ?? 'NatGatewayFailed', `NAT gateway ${s.id} is ${st}: ${d?.FailureMessage ?? ''}`);
      }
      return { ref: nid, key: nid, atts: { NatGatewayId: nid } };
    }
    case VPCE: {
      const v = (await e.send(new ec2.CreateVpcEndpointCommand(x))).VpcEndpoint!;
      const vid = v.VpcEndpointId!;
      cleanup.push(async () => {
        await e.send(new ec2.DeleteVpcEndpointsCommand({ VpcEndpointIds: [vid] }));
        await gone(async () => (await e.send(new ec2.DescribeVpcEndpointsCommand({ VpcEndpointIds: [vid] }))).VpcEndpoints?.[0]?.State);
      });
      const st = await settle(async () => (await e.send(new ec2.DescribeVpcEndpointsCommand({ VpcEndpointIds: [vid] }))).VpcEndpoints?.[0]?.State);
      if (st && /fail|rejected/i.test(st)) throw new Rejected('VpcEndpointFailed', `VPC endpoint ${s.id} is ${st}`);
      return { ref: vid, key: vid, atts: { Id: vid } };
    }
    case PG: {
      await e.send(new ec2.CreatePlacementGroupCommand(x));
      cleanup.push(() => e.send(new ec2.DeletePlacementGroupCommand({ GroupName: x.GroupName })));
      return { ref: x.GroupName, key: x.GroupName, atts: { GroupName: x.GroupName } };
    }
    case PL: {
      const l = (await e.send(new ec2.CreateManagedPrefixListCommand(x))).PrefixList!;
      const lid = l.PrefixListId!;
      cleanup.push(() => e.send(new ec2.DeleteManagedPrefixListCommand({ PrefixListId: lid })));
      const st = await settle(async () => (await e.send(new ec2.DescribeManagedPrefixListsCommand({ PrefixListIds: [lid] }))).PrefixLists?.[0]?.State);
      if (st && /fail/.test(st)) throw new Rejected('PrefixListFailed', `prefix list ${s.id} is ${st}`);
      return { ref: lid, key: lid, atts: { PrefixListId: lid, Arn: l.PrefixListArn, Version: String(l.Version ?? 1), OwnerId: l.OwnerId } };
    }
    case DHCP: {
      const d = (await e.send(new ec2.CreateDhcpOptionsCommand(x))).DhcpOptions!;
      cleanup.push(() => e.send(new ec2.DeleteDhcpOptionsCommand({ DhcpOptionsId: d.DhcpOptionsId })));
      return { ref: d.DhcpOptionsId!, key: d.DhcpOptionsId!, atts: { DhcpOptionsId: d.DhcpOptionsId } };
    }
    case KEY: {
      const k = x.PublicKeyMaterial !== undefined
        ? await e.send(new ec2.ImportKeyPairCommand({ ...x, PublicKeyMaterial: Buffer.from(x.PublicKeyMaterial, 'utf8') }))
        : await e.send(new ec2.CreateKeyPairCommand(x));
      cleanup.push(() => e.send(new ec2.DeleteKeyPairCommand({ KeyPairId: k.KeyPairId })));
      return { ref: x.KeyName, key: k.KeyPairId!, atts: { KeyPairId: k.KeyPairId, KeyFingerprint: k.KeyFingerprint } };
    }
    case ENI: {
      const n = (await e.send(new ec2.CreateNetworkInterfaceCommand(x))).NetworkInterface!;
      cleanup.push(() => e.send(new ec2.DeleteNetworkInterfaceCommand({ NetworkInterfaceId: n.NetworkInterfaceId })));
      if (a.SourceDestCheck !== undefined) await e.send(new ec2.ModifyNetworkInterfaceAttributeCommand({ NetworkInterfaceId: n.NetworkInterfaceId, SourceDestCheck: { Value: a.SourceDestCheck } }));
      return { ref: n.NetworkInterfaceId!, key: n.NetworkInterfaceId!, atts: { Id: n.NetworkInterfaceId, PrimaryPrivateIpAddress: n.PrivateIpAddress } };
    }
    case SCR: {
      const r = (await e.send(new ec2.CreateSubnetCidrReservationCommand(x))).SubnetCidrReservation!;
      cleanup.push(() => e.send(new ec2.DeleteSubnetCidrReservationCommand({ SubnetCidrReservationId: r.SubnetCidrReservationId })));
      return { ref: r.SubnetCidrReservationId!, key: r.SubnetCidrReservationId!, atts: { Id: r.SubnetCidrReservationId } };
    }
    case FLOW: {
      const r = await e.send(new ec2.CreateFlowLogsCommand(x));
      for (const fid of r.FlowLogIds ?? []) cleanup.push(() => e.send(new ec2.DeleteFlowLogsCommand({ FlowLogIds: [fid] })));
      const u = r.Unsuccessful?.[0]?.Error;
      if (u || !(r.FlowLogIds ?? []).length) throw new Rejected(u?.Code ?? 'FlowLogFailed', u?.Message ?? `flow log ${s.id} was not created`);
      return { ref: r.FlowLogIds![0], key: r.FlowLogIds![0], atts: { Id: r.FlowLogIds![0] } };
    }
    case TGW: {
      const t = (await e.send(new ec2.CreateTransitGatewayCommand(x))).TransitGateway!;
      const tid = t.TransitGatewayId!;
      cleanup.push(async () => {
        await e.send(new ec2.DeleteTransitGatewayCommand({ TransitGatewayId: tid }));
        await gone(async () => (await e.send(new ec2.DescribeTransitGatewaysCommand({ TransitGatewayIds: [tid] }))).TransitGateways?.[0]?.State);
      });
      const st = await settle(async () => (await e.send(new ec2.DescribeTransitGatewaysCommand({ TransitGatewayIds: [tid] }))).TransitGateways?.[0]?.State);
      if (st !== 'available') throw new Rejected('TransitGatewayFailed', `transit gateway ${s.id} is ${st}`);
      return { ref: tid, key: tid, atts: { Id: tid, TransitGatewayArn: t.TransitGatewayArn } };
    }
    case TGW_RTB: {
      const t = (await e.send(new ec2.CreateTransitGatewayRouteTableCommand(x))).TransitGatewayRouteTable!;
      const tid = t.TransitGatewayRouteTableId!;
      cleanup.push(async () => {
        await e.send(new ec2.DeleteTransitGatewayRouteTableCommand({ TransitGatewayRouteTableId: tid }));
        await gone(async () => (await e.send(new ec2.DescribeTransitGatewayRouteTablesCommand({ TransitGatewayRouteTableIds: [tid] }))).TransitGatewayRouteTables?.[0]?.State);
      });
      await settle(async () => (await e.send(new ec2.DescribeTransitGatewayRouteTablesCommand({ TransitGatewayRouteTableIds: [tid] }))).TransitGatewayRouteTables?.[0]?.State);
      return { ref: tid, key: tid, atts: { TransitGatewayRouteTableId: tid } };
    }
    case TGW_ROUTE: {
      await e.send(new ec2.CreateTransitGatewayRouteCommand(x));
      cleanup.push(() => e.send(new ec2.DeleteTransitGatewayRouteCommand({ TransitGatewayRouteTableId: x.TransitGatewayRouteTableId, DestinationCidrBlock: x.DestinationCidrBlock })));
      return { ref: `cdkpf-${s.id}`, key: '', atts: {} };
    }
    case TGW_VPC_ATT: case TGW_ATT: {
      const t = (await e.send(new ec2.CreateTransitGatewayVpcAttachmentCommand(x))).TransitGatewayVpcAttachment!;
      const tid = t.TransitGatewayAttachmentId!;
      cleanup.push(async () => {
        await e.send(new ec2.DeleteTransitGatewayVpcAttachmentCommand({ TransitGatewayAttachmentId: tid }));
        await gone(async () => (await e.send(new ec2.DescribeTransitGatewayVpcAttachmentsCommand({ TransitGatewayAttachmentIds: [tid] }))).TransitGatewayVpcAttachments?.[0]?.State);
      });
      const st = await settle(async () => (await e.send(new ec2.DescribeTransitGatewayVpcAttachmentsCommand({ TransitGatewayAttachmentIds: [tid] }))).TransitGatewayVpcAttachments?.[0]?.State);
      if (st && /fail|rejected/i.test(st)) throw new Rejected('TransitGatewayAttachmentFailed', `attachment ${s.id} is ${st}`);
      return { ref: tid, key: tid, atts: { Id: tid } };
    }
    case CGW: {
      const g = (await e.send(new ec2.CreateCustomerGatewayCommand(x))).CustomerGateway!;
      cleanup.push(() => e.send(new ec2.DeleteCustomerGatewayCommand({ CustomerGatewayId: g.CustomerGatewayId })));
      return { ref: g.CustomerGatewayId!, key: g.CustomerGatewayId!, atts: { CustomerGatewayId: g.CustomerGatewayId } };
    }
    case VGW: {
      const g = (await e.send(new ec2.CreateVpnGatewayCommand(x))).VpnGateway!;
      cleanup.push(() => e.send(new ec2.DeleteVpnGatewayCommand({ VpnGatewayId: g.VpnGatewayId })));
      return { ref: g.VpnGatewayId!, key: g.VpnGatewayId!, atts: { VPNGatewayId: g.VpnGatewayId } };
    }
    case VPN: {
      const v = (await e.send(new ec2.CreateVpnConnectionCommand(x))).VpnConnection!;
      const vid = v.VpnConnectionId!;
      cleanup.push(async () => {
        await e.send(new ec2.DeleteVpnConnectionCommand({ VpnConnectionId: vid }));
        await gone(async () => (await e.send(new ec2.DescribeVpnConnectionsCommand({ VpnConnectionIds: [vid] }))).VpnConnections?.[0]?.State);
      });
      return { ref: vid, key: vid, atts: { VpnConnectionId: vid } };
    }
    case IEW: {
      const w = (await e.send(new ec2.CreateInstanceEventWindowCommand(x))).InstanceEventWindow!;
      cleanup.push(() => e.send(new ec2.DeleteInstanceEventWindowCommand({ InstanceEventWindowId: w.InstanceEventWindowId, ForceDelete: true })));
      return { ref: w.InstanceEventWindowId!, key: w.InstanceEventWindowId!, atts: { InstanceEventWindowId: w.InstanceEventWindowId } };
    }
    case TMT: {
      const t = (await e.send(new ec2.CreateTrafficMirrorTargetCommand(x))).TrafficMirrorTarget!;
      cleanup.push(() => e.send(new ec2.DeleteTrafficMirrorTargetCommand({ TrafficMirrorTargetId: t.TrafficMirrorTargetId })));
      return { ref: t.TrafficMirrorTargetId!, key: t.TrafficMirrorTargetId!, atts: { Id: t.TrafficMirrorTargetId } };
    }
    case SECNET: {
      const n = (await e.send(new ec2.CreateSecondaryNetworkCommand(x))).SecondaryNetwork!;
      cleanup.push(() => e.send(new ec2.DeleteSecondaryNetworkCommand({ SecondaryNetworkId: n.SecondaryNetworkId })));
      return { ref: n.SecondaryNetworkId!, key: n.SecondaryNetworkId!, atts: { SecondaryNetworkId: n.SecondaryNetworkId, SecondaryNetworkArn: n.SecondaryNetworkArn } };
    }
    case CVPN: {
      const r = await e.send(new ec2.CreateClientVpnEndpointCommand(x));
      cleanup.push(() => e.send(new ec2.DeleteClientVpnEndpointCommand({ ClientVpnEndpointId: r.ClientVpnEndpointId })));
      return { ref: r.ClientVpnEndpointId!, key: r.ClientVpnEndpointId!, atts: {} };
    }
    case CVPN_AUTH: {
      await e.send(new ec2.AuthorizeClientVpnIngressCommand(x));
      cleanup.push(() => e.send(new ec2.RevokeClientVpnIngressCommand({ ClientVpnEndpointId: x.ClientVpnEndpointId, TargetNetworkCidr: x.TargetNetworkCidr, AccessGroupId: x.AccessGroupId, RevokeAllGroups: x.AuthorizeAllGroups })));
      return { ref: `cdkpf-${s.id}`, key: '', atts: {} };
    }
    case BUCKET: {
      await c.s3.send(new CreateBucketCommand({ Bucket: x.Bucket }));
      cleanup.push(() => c.s3.send(new DeleteBucketCommand({ Bucket: x.Bucket })));
      return { ref: x.Bucket, key: x.Bucket, atts: { Arn: `arn:aws:s3:::${x.Bucket}`, BucketName: x.Bucket } };
    }
    case LOG_GROUP: {
      await c.logs.send(new CreateLogGroupCommand({ logGroupName: x.logGroupName }));
      cleanup.push(() => c.logs.send(new DeleteLogGroupCommand({ logGroupName: x.logGroupName })));
      if (a.RetentionInDays !== undefined) await c.logs.send(new PutRetentionPolicyCommand({ logGroupName: x.logGroupName, retentionInDays: a.RetentionInDays }));
      return { ref: x.logGroupName, key: x.logGroupName, atts: { Arn: `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:${x.logGroupName}:*` } };
    }
    default:
      throw new MapperError(`${s.id}: no call for ${s.type}`);
  }
}

// ---------------------------------------------------------------- round trip

/** 送った値のうち、Describe が同じ名前・同じ形で返す項目（タイプ -> 項目）。 */
export const ECHOED: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['CidrBlock', 'InstanceTenancy'],
  [SUBNET]: ['VpcId', 'CidrBlock', 'AvailabilityZone', 'AvailabilityZoneId', 'Ipv6Native'],
  [VOLUME]: ['AvailabilityZone', 'Encrypted', 'Iops', 'Size', 'VolumeType', 'MultiAttachEnabled', 'Throughput', 'SnapshotId'],
  [INSTANCE]: ['ImageId', 'InstanceType', 'SubnetId'],
  [NATGW]: ['SubnetId', 'ConnectivityType'],
  [VPCE]: ['VpcId', 'ServiceName', 'VpcEndpointType'],
  [PG]: ['GroupName', 'Strategy', 'PartitionCount', 'SpreadLevel'],
  [PL]: ['PrefixListName', 'AddressFamily', 'MaxEntries'],
  [KEY]: ['KeyName'],
  [ENI]: ['SubnetId', 'Description', 'InterfaceType'],
  [VGW]: ['Type', 'AmazonSideAsn'],
  [IEW]: ['Name', 'CronExpression'],
};

async function describe(e: ec2.EC2Client, type: string, key: string): Promise<any> {
  switch (type) {
    case VPC: return (await e.send(new ec2.DescribeVpcsCommand({ VpcIds: [key] }))).Vpcs?.[0];
    case SUBNET: return (await e.send(new ec2.DescribeSubnetsCommand({ SubnetIds: [key] }))).Subnets?.[0];
    case VOLUME: return (await e.send(new ec2.DescribeVolumesCommand({ VolumeIds: [key] }))).Volumes?.[0];
    case INSTANCE: return (await e.send(new ec2.DescribeInstancesCommand({ InstanceIds: [key] }))).Reservations?.[0]?.Instances?.[0];
    case NATGW: return (await e.send(new ec2.DescribeNatGatewaysCommand({ NatGatewayIds: [key] }))).NatGateways?.[0];
    case VPCE: return (await e.send(new ec2.DescribeVpcEndpointsCommand({ VpcEndpointIds: [key] }))).VpcEndpoints?.[0];
    case PG: return (await e.send(new ec2.DescribePlacementGroupsCommand({ GroupNames: [key] }))).PlacementGroups?.[0];
    case PL: return (await e.send(new ec2.DescribeManagedPrefixListsCommand({ PrefixListIds: [key] }))).PrefixLists?.[0];
    case KEY: return (await e.send(new ec2.DescribeKeyPairsCommand({ KeyPairIds: [key] }))).KeyPairs?.[0];
    case ENI: return (await e.send(new ec2.DescribeNetworkInterfacesCommand({ NetworkInterfaceIds: [key] }))).NetworkInterfaces?.[0];
    case VGW: return (await e.send(new ec2.DescribeVpnGatewaysCommand({ VpnGatewayIds: [key] }))).VpnGateways?.[0];
    case IEW: return (await e.send(new ec2.DescribeInstanceEventWindowsCommand({ InstanceEventWindowIds: [key] }))).InstanceEventWindows?.[0];
    default: return undefined;
  }
}

/** 往復比較の対象（送ったもののうち ECHOED の項目）。 */
export function echoedView(type: string, create: P): P {
  const out: P = {};
  for (const k of ECHOED[type] ?? []) if (create[k] !== undefined) out[k] = create[k];
  return out;
}

async function roundTrip(e: ec2.EC2Client, s: Step, sent: Call, key: string): Promise<string[]> {
  const view = echoedView(s.type, sent.create);
  if (!Object.keys(view).length || !key) return [];
  const got = await describe(e, s.type, key);
  if (got === undefined) return [`${s.id}: missing in Describe response`];
  const g: P = { ...got };
  if (s.type === INSTANCE) g.InstanceType = got.InstanceType;
  if (s.type === VGW && g.AmazonSideAsn !== undefined) g.AmazonSideAsn = Number(g.AmazonSideAsn);
  return subsetMismatches(canonicalJson(view), canonicalJson(g), `${s.id}.`);
}

/** エラー文中の呼び出しごとの値（作った Id、生成した名前）を論理 Id に戻す（資格判定と最小化が文面で判断するため）。 */
export function maskIds(message: string, values: Record<string, string>, names: Record<string, string>): string {
  let m = message;
  const pairs: [string, string][] = [];
  for (const [k, v] of Object.entries(values)) {
    const lit = /^\$\{cdkpf:lit:([^}]+)\}$/.exec(k);
    if (lit) { pairs.push([v, lit[1]]); continue; }
    if (k.startsWith('${cdkpf:cert:')) { pairs.push([v, '<certificate>']); continue; }
    const tun = /^\$\{cdkpf:tunnel:([^}]+)\}$/.exec(k);
    if (tun) { pairs.push([tun[1], v]); continue; }
    const r = /^\$\{cdkpf:(?:ref|att):([^}]+)\}$/.exec(k);
    if (r && v && v.length > 6 && /^(vpc|subnet|sg|igw|rtb|acl|vol|lt|i|eipalloc|nat|vpce|pl|dopt|key|eni|scr|fl|tgw|tgw-rtb|tgw-attach|cgw|vgw|vpn|iew|tmt|secnet|cdkpf)-/.test(v)) pairs.push([v, `<${r[1]}>`]);
  }
  for (const [k, v] of Object.entries(names)) pairs.push([v, `<name:${/^cdkpf-(.+)-NAME$/.exec(k)?.[1] ?? k}>`]);
  pairs.sort((a, b) => b[0].length - a[0].length);
  for (const [v, label] of pairs) m = m.split(v).join(label);
  return m;
}

/**
 * リテラルの Id の代役: VPC を 1 つ（10.254.0.0/16）と、その中のサブネット（n 番目は 10.254.n.0/24、AZ は us-east-1 の n 番目）、
 * ルートテーブル、セキュリティグループ。値は TOKEN.lit に入れ、エラー文ではリテラルに戻す。
 */
async function createLiterals(e: ec2.EC2Client, literals: readonly string[], values: Record<string, string>, cleanup: Cleanup[]): Promise<void> {
  if (!literals.length) return;
  const v = (await e.send(new ec2.CreateVpcCommand({ CidrBlock: '10.254.0.0/16' }))).Vpc!;
  cleanup.push(() => e.send(new ec2.DeleteVpcCommand({ VpcId: v.VpcId })));
  for (const l of literals.filter((x) => x.startsWith('vpc-'))) values[TOKEN.lit(l)] = v.VpcId!;
  let n = 0;
  for (const l of literals) {
    if (l.startsWith('subnet-')) {
      const sn = (await e.send(new ec2.CreateSubnetCommand({ VpcId: v.VpcId, CidrBlock: `10.254.${n}.0/24`, AvailabilityZone: AZS[n % AZS.length] }))).Subnet!;
      n++;
      cleanup.push(() => e.send(new ec2.DeleteSubnetCommand({ SubnetId: sn.SubnetId })));
      values[TOKEN.lit(l)] = sn.SubnetId!;
    } else if (l.startsWith('rtb-')) {
      const t = (await e.send(new ec2.CreateRouteTableCommand({ VpcId: v.VpcId }))).RouteTable!;
      cleanup.push(() => e.send(new ec2.DeleteRouteTableCommand({ RouteTableId: t.RouteTableId })));
      values[TOKEN.lit(l)] = t.RouteTableId!;
    } else if (l.startsWith('sg-')) {
      const g = await e.send(new ec2.CreateSecurityGroupCommand({ VpcId: v.VpcId, GroupName: `cdkpf-${l}-${randomBytes(4).toString('hex')}`, Description: 'cdkpf stand-in' }));
      cleanup.push(() => e.send(new ec2.DeleteSecurityGroupCommand({ GroupId: g.GroupId })));
      values[TOKEN.lit(l)] = g.GroupId!;
    }
  }
}

let tunnelSeq = 0;
/**
 * エミュレータ 1.0.1111 はトンネル内側 CIDR をアカウント全体で、消した VPN 接続の分まで一意にさせる（AWS は同じ仮想プライベート
 * ゲートウェイの中で一意）。同じ CIDR を書く変異体が続けて断られないよう、予約範囲の外の、揃った /30 だけ 3 番目のオクテットを
 * 呼び出しごとに替える（169.254.10-160.x/30。サイズ、揃い、予約範囲の判定は変わらない）。
 */
export function rotateTunnelCidrs(sent: Call, values: Record<string, string>): Call {
  const opts = (sent.create as any).Options;
  if (!Array.isArray(opts?.TunnelOptions)) return sent;
  const out = clone(sent);
  for (const t of (out.create as any).Options.TunnelOptions) {
    const m = typeof t?.TunnelInsideCidr === 'string' ? /^169\.254\.(\d+)\.(\d+)\/30$/.exec(t.TunnelInsideCidr) : null;
    if (!m || Number(m[1]) < 10 || Number(m[1]) > 160 || Number(m[2]) % 4 !== 0) continue;
    const seq = tunnelSeq++;
    const rewritten = `169.254.${10 + (Math.floor(seq / 64) % 151)}.${(seq % 64) * 4}/30`;
    values[`\${cdkpf:tunnel:${rewritten}}`] = t.TunnelInsideCidr;
    t.TunnelInsideCidr = rewritten;
  }
  return out;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: Ec2ApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
  const cleanup: Cleanup[] = [];
  const values: Record<string, string> = {};
  const names: Record<string, string> = {};
  const hex = randomBytes(4).toString('hex');
  for (const s of api.steps) {
    names[TOKEN.name(s.id)] = s.type === BUCKET ? `cdkpf-${s.id.toLowerCase().replace(/[^a-z0-9]/g, '')}-${hex}` : `cdkpf-${s.id}-${hex}`;
  }
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: maskIds(se?.message ?? String(e?.message ?? e), values, names) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    if (e instanceof Rejected) return { outcome: 'rejected', errorCode: e.code, errorMessage: maskIds(e.message, values, names) };
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented' || /not (yet )?implemented|UnsupportedOperation/i.test(se.code)) {
      return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    }
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: maskIds(se.message, values, names) };
  };
  const created: { step: Step; sent: Call; key: string }[] = [];
  try {
    try {
      await createLiterals(c.ec2, api.literals, values, cleanup);
    } catch (e) {
      return fail('prerequisite literal ids', e);
    }
    for (const s of api.steps) {
      let sent: Call;
      try {
        for (const m of JSON.stringify(s.call).matchAll(/\$\{cdkpf:cert:([^}]+)\}/g)) values[m[0]] = await certificate(c, m[1]);
        for (const m of JSON.stringify(s.call).matchAll(/\$\{cdkpf:ssm:([^}]+)\}/g)) {
          if (!c.ssmCache.has(m[1])) c.ssmCache.set(m[1], (await c.ssm.send(new GetParameterCommand({ Name: m[1] }))).Parameter!.Value!);
          values[m[0]] = c.ssmCache.get(m[1])!;
        }
        sent = replaceTokens(s.call, values, names);
        if (s.type === VPN) sent = rotateTunnelCidrs(sent, values);
      } catch (e) {
        return fail(`tokens ${s.id}`, e);
      }
      let r: Created;
      try {
        r = await create(c, s, sent, values, cleanup);
      } catch (e) {
        return STAND_INS.includes(s.type) ? fail(`prerequisite ${s.id}`, e) : reject(e, `create ${s.id}`);
      }
      values[TOKEN.ref(s.id)] = r.ref;
      for (const [k, v] of Object.entries(r.atts)) if (v !== undefined) values[TOKEN.att(s.id, k)] = v;
      created.push({ step: s, sent, key: r.key });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        mismatches.push(...(await roundTrip(c.ec2, x.step, x.sent, x.key)).map((m) => maskIds(m, values, names)));
      } catch (e) {
        return fail(`describe ${x.step.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

type PathT = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

const EC2_TYPES = ORDER.filter((t) => !STAND_INS.includes(t));

/**
 * 変異の対象にするリソース: pass と fail で違う（または fail にだけある）リソースのタイプの、pass のリソース。
 * 見つからなければ pass の EC2 リソースすべて。論理 ID 順。
 */
export function targetsOf(pass: any, fail?: any): string[] {
  const pr: Record<string, any> = pass?.Resources ?? {};
  const fr: Record<string, any> = fail?.Resources ?? {};
  const types = new Set<string>();
  for (const [id, r] of Object.entries(fr)) if (JSON.stringify(pr[id]) !== JSON.stringify(r)) types.add(String(r?.Type));
  const ids = Object.keys(pr).sort().filter((x) => EC2_TYPES.includes(pr[x]?.Type));
  const hit = ids.filter((x) => types.has(pr[x].Type));
  return hit.length ? hit : ids;
}

const propsAt = (template: any, id: string): P => (isObj(template?.Resources?.[id]?.Properties) ? template.Resources[id].Properties : {});

function withProps(template: any, id: string, props: P): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

function leaves(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 8 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 8) return [];
  const here: [PathT, unknown][] = at.length ? [[at, v]] : [];
  if (intrinsic(v)) return here;
  if (Array.isArray(v)) return [...here, ...v.flatMap((x, i) => nodes(x, [...at, i], depth + 1))];
  if (isObj(v)) return [...here, ...Object.entries(v).flatMap(([k, x]) => nodes(x, [...at, k], depth + 1))];
  return here;
}

const getAt = (v: any, at: PathT): any => at.reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), v);

function setAt(base: P, at: PathT, value: unknown): P {
  const w = clone(base);
  let o: any = w;
  for (let i = 0; i < at.length - 1; i++) {
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
    o = o[at[i]];
  }
  o[at[at.length - 1]] = clone(value);
  return w;
}

function deleteAt(base: P, at: PathT): P {
  const w = clone(base);
  const parent = getAt(w, at.slice(0, -1));
  const k = at[at.length - 1];
  if (Array.isArray(parent) && typeof k === 'number') parent.splice(k, 1);
  else if (isObj(parent)) delete parent[k as string];
  return w;
}

// ---------------------------------------------------------------- mutants

const ENUMS: Record<string, unknown[]> = {
  VolumeType: ['gp2', 'gp3', 'io1', 'io2', 'st1', 'sc1', 'standard', 'GP3'],
  InstanceType: ['t3.micro', 't3.nano', 't2.micro', 't4g.micro', 'c5.xlarge', 'm5.large', 'c6g.large', 'm7i.large', 't3.mega'],
  Strategy: ['cluster', 'spread', 'partition', 'Cluster'],
  SpreadLevel: ['host', 'rack'],
  Tenancy: ['default', 'dedicated', 'host'],
  InstanceTenancy: ['default', 'dedicated', 'host'],
  ConnectivityType: ['public', 'private'],
  VpcEndpointType: ['Interface', 'Gateway', 'GatewayLoadBalancer', 'Resource', 'ServiceNetwork'],
  LogDestinationType: ['cloud-watch-logs', 's3', 'kinesis-data-firehose'],
  TrafficType: ['ALL', 'ACCEPT', 'REJECT'],
  AddressFamily: ['IPv4', 'IPv6', 'ipv4'],
  CPUCredits: ['standard', 'unlimited', 'Unlimited'],
  CpuCredits: ['standard', 'unlimited'],
  RuleAction: ['allow', 'deny'],
  Domain: ['vpc', 'standard'],
  ReservationType: ['prefix', 'explicit'],
  MaxAggregationInterval: [60, 600, 30, 300],
  AvailabilityZone: ['us-east-1a', 'us-east-1b', 'us-east-1f', 'us-west-2a'],
  KeyType: ['rsa', 'ed25519'],
  NetworkType: ['rdma'],
  ServiceName: ['com.amazonaws.us-east-1.s3', 'com.amazonaws.us-east-1.dynamodb', 'com.amazonaws.us-east-1.ssm', 'com.amazonaws.us-west-2.s3', 'com.amazonaws.us-east-1.nosuch'],
  Protocol: ['-1', '6', '17', '1', '58', 'tcp'],
};

function cidrSamples(v: string): string[] {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(v);
  if (!m) return [];
  const len = Number(m[5]);
  const ip = `${m[1]}.${m[2]}.${m[3]}.${m[4]}`;
  const out = [15, 16, 17, 24, 27, 28, 29, len - 1, len + 1].filter((n) => n >= 0 && n <= 32 && n !== len).map((n) => `${ip}/${n}`);
  out.push(`${m[1]}.${m[2]}.${m[3]}.${Number(m[4]) + 1}/${len}`);
  return [...new Set(out)];
}

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, 65536, 2147483648])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    const enums = ENUMS[key];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number' && !enums) for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v) && !enums) for (const n of numberSamples(Number(v))) yield ['number', setAt(base, at, String(n))];
    if (typeof v === 'string' && /Cidr/i.test(key)) for (const x of cidrSamples(v)) yield ['cidr', setAt(base, at, x)];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && key !== 'Value' && key !== 'Key') yield ['empty-string', setAt(base, at, '')];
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

/** タイプごとに、pass テンプレートに無い項目を足してみる。 */
const ADDITIONS: Record<string, [string, unknown][]> = {
  [VOLUME]: [
    ['Iops', 3000], ['Iops', 100], ['Iops', 64000], ['Throughput', 125], ['Throughput', 1000], ['Throughput', 2000],
    ['MultiAttachEnabled', true], ['Encrypted', true], ['Encrypted', false], ['VolumeType', 'io2'], ['VolumeType', 'st1'],
    ['Size', 1], ['Size', 125], ['Size', 16385], ['KmsKeyId', 'alias/aws/ebs'], ['AutoEnableIO', true],
    ['VolumeInitializationRate', 100], ['Tags', [{ Key: 'k', Value: 'v' }]],
  ],
  [INSTANCE]: [
    ['CreditSpecification', { CPUCredits: 'unlimited' }], ['CpuOptions', { CoreCount: 1, ThreadsPerCore: 1 }], ['CpuOptions', { ThreadsPerCore: 2 }],
    ['HibernationOptions', { Configured: true }], ['EnclaveOptions', { Enabled: true }], ['Ipv6AddressCount', 1],
    ['Tenancy', 'dedicated'], ['Tenancy', 'host'], ['Monitoring', true], ['EbsOptimized', true], ['DisableApiTermination', false],
    ['SourceDestCheck', false], ['InstanceInitiatedShutdownBehavior', 'terminate'], ['PrivateIpAddress', '10.0.0.10'],
    ['UserData', Buffer.from('#!/bin/bash\necho hi\n').toString('base64')], ['UserData', 'A'.repeat(16385)],
    ['BlockDeviceMappings', [{ DeviceName: '/dev/xvda', Ebs: { VolumeSize: 4, VolumeType: 'gp3' } }]],
    ['BlockDeviceMappings', [{ DeviceName: '/dev/xvda', Ebs: { VolumeSize: 8, VolumeType: 'io1' } }]],
    ['MetadataOptions', { HttpTokens: 'required', HttpPutResponseHopLimit: 65 }],
    ['Tags', [{ Key: 'Name', Value: 'n' }]],
  ],
  [LT]: [
    ['VersionDescription', 'd'.repeat(256)], ['LaunchTemplateName', 'ab'], ['LaunchTemplateName', 'a b c'], ['LaunchTemplateName', 'a'.repeat(129)],
  ],
  [SUBNET]: [
    ['MapPublicIpOnLaunch', true], ['EnableDns64', true], ['Ipv6Native', true], ['AvailabilityZone', 'us-west-2a'], ['AvailabilityZoneId', 'use1-az1'],
  ],
  [VPC]: [['EnableDnsHostnames', true], ['EnableDnsSupport', false], ['InstanceTenancy', 'dedicated']],
  [NATGW]: [['ConnectivityType', 'private'], ['SecondaryPrivateIpAddressCount', 2], ['SecondaryPrivateIpAddressCount', 32], ['PrivateIpAddress', '10.0.0.4']],
  [VPCE]: [['PrivateDnsEnabled', true], ['VpcEndpointType', 'Interface'], ['VpcEndpointType', 'Gateway'], ['IpAddressType', 'dualstack'],
    ['PolicyDocument', { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' }] }]],
  [PG]: [['PartitionCount', 2], ['PartitionCount', 8], ['SpreadLevel', 'host'], ['SpreadLevel', 'rack']],
  [PL]: [['MaxEntries', 1000], ['MaxEntries', 1001], ['PrefixListName', 'com.amazonaws.x']],
  [DHCP]: [['NtpServers', ['1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4', '5.5.5.5']], ['DomainNameServers', ['1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4', '5.5.5.5']],
    ['NetbiosNodeType', 2], ['NetbiosNodeType', 1], ['DomainName', 'example.com']],
  [TGW]: [['AmazonSideAsn', 64511], ['AmazonSideAsn', 4294967295], ['TransitGatewayCidrBlocks', ['10.99.0.0/24']], ['TransitGatewayCidrBlocks', ['10.99.0.0/25']]],
  [FLOW]: [['MaxAggregationInterval', 60], ['MaxAggregationInterval', 120], ['LogFormat', '${srcaddr}'], ['LogFormat', '${nosuchfield}']],
  [SECNET]: [['Ipv4CidrBlock', '10.1.0.0/28'], ['Ipv4CidrBlock', '10.1.0.0/15']],
};

function* gAdditions(type: string, base: P): Gen {
  for (const [k, v] of ADDITIONS[type] ?? []) if (JSON.stringify(base[k]) !== JSON.stringify(v)) yield ['addition', { ...clone(base), [k]: clone(v) }];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const ec2Family: ApiFamily = {
  name: 'ec2',
  resourceTypes: ORDER,
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-ec2-') && !id.startsWith('pf-ec2-sg-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-ec2-client-vpn-cert-region': 'the fail is a certificate ARN in a Region other than the stack\'s; the emulator call runs in us-east-1 with an imported stand-in certificate, so pass and fail send the same input',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const id of targetsOf(pass, fail)) {
      const type = pass.Resources[id].Type;
      const base = clone(propsAt(pass, id));
      if (fail?.Resources?.[id]?.Type === type) for (const [kind, p] of gFromFail(base, propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
      for (const g of [gOmission, gValues, gDuplicates]) for (const [kind, p] of g(base)) yield [kind, withProps(pass, id, p)];
      for (const [kind, p] of gAdditions(type, base)) yield [kind, withProps(pass, id, p)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of targetsOf(template)) {
      const props = propsAt(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const ids = targetsOf(template);
    if (!ids.length) return 'no EC2 resource';
    return Object.fromEntries(ids.map((id) => [id, { Type: template.Resources[id].Type, Properties: propsAt(template, id) }]));
  },
};
