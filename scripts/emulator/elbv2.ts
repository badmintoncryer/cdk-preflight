/**
 * emulator-sweep の ELBv2 ファミリー:
 *   AWS::ElasticLoadBalancingV2::TargetGroup         -> CreateTargetGroup（+ ModifyTargetGroupAttributes、RegisterTargets）
 *   AWS::ElasticLoadBalancingV2::LoadBalancer        -> CreateLoadBalancer（+ ModifyLoadBalancerAttributes、
 *                                                       EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic があれば SetSecurityGroups）
 *   AWS::ElasticLoadBalancingV2::Listener            -> CreateListener（+ ModifyListenerAttributes）
 *   AWS::ElasticLoadBalancingV2::ListenerRule        -> CreateRule
 *   AWS::ElasticLoadBalancingV2::ListenerCertificate -> AddListenerCertificates
 * 読み戻しは DescribeTargetGroups / DescribeTargetGroupAttributes / DescribeTargetHealth、DescribeLoadBalancers /
 * DescribeLoadBalancerAttributes、DescribeListeners / DescribeListenerAttributes、DescribeRules、DescribeListenerCertificates。
 * 後片付けは DeleteLoadBalancer（リスナーとルールも消える）、DeleteTargetGroup（使用中の間は待って繰り返す）、
 * 前提リソースの削除。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを依存順（DependsOn と Ref / GetAtt / Fn::Sub の ${X}、
 * 同順位は論理 ID 順）に 1 つずつ API に写して送り、ELBv2 のどれか 1 つの呼び出しが拒否されればスタックと同じく拒否とする。
 * 前提になる AWS::EC2::VPC / Subnet / SecurityGroup / EIP はテンプレートのとおりに先に作り、その失敗は inconclusive。
 *
 * 写し方の前提:
 *   - ベンチの既定 VPC を直書きしたフィクスチャ（bench/verify-rule.sh の localize_vpc が読み替える ID）は、接続ごとに作る
 *     代わりの VPC（172.31.0.0/16 + Amazon の IPv6 /56 + インターネットゲートウェイ）に読み替える: vpc-4331593e -> その VPC、
 *     subnet-2e0a500f / subnet-ab11fde7 / subnet-7f91c820 -> use1-az2 / az4 / az6（エミュレータの us-east-1b / d / f）の
 *     サブネット（最初の 1 つは IPv6 付き。ベンチの既定サブネットと同じ）、sg-7d699f61 -> その VPC の default グループ。
 *     ほかの ID リテラルはそのまま送る（存在しない ID は本物と同じく NotFound になる）。
 *   - `{{resolve:ssm:/cdkpf/fixtures/acm/...}}`（ベンチの検証済み証明書）は、接続ごとにエミュレータの ACM に取り込んだ
 *     自己署名証明書の ARN にする。エミュレータは CreateListener で証明書を引き（存在しない ARN は CertificateNotFound、
 *     RequestCertificate の未検証の証明書は UnsupportedCertificate、実測）、取り込んだ証明書なら通る。
 *     ほかの `{{resolve:...}}` は MapperError。
 *   - Name を書かない TargetGroup / LoadBalancer には、CloudFormation と同じく名前を生成する（`cdkpf-<16 進>`）。
 *   - AuthenticateCognitoConfig / AuthenticateOidcConfig の SessionTimeout（CloudFormation では文字列）は数値に、
 *     Priority / Port などの数字の文字列は数値に、"true" / "false" は真偽値にする。
 * 未知のプロパティ、それ以外の組み込み関数、対象以外のリソース（TrustStore、Lambda、IAM、S3、カスタムリソース）は
 * MapperError。黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる。
 */
import { execFileSync } from 'child_process';
import { randomBytes } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
// scripts/ は開発時だけ走る（client-acm / client-elastic-load-balancing-v2 は emulator-sweep 用の devDependency、client-ec2 は bundledDeps）
// eslint-disable-next-line import/no-extraneous-dependencies
import { ACMClient, ImportCertificateCommand } from '@aws-sdk/client-acm';
import {
  AllocateAddressCommand, AttachInternetGatewayCommand, CreateInternetGatewayCommand, CreateSecurityGroupCommand, CreateSubnetCommand, CreateVpcCommand, DeleteSecurityGroupCommand,
  DeleteSubnetCommand, DeleteVpcCommand, DescribeSecurityGroupsCommand, DescribeVpcsCommand, EC2Client, ReleaseAddressCommand,
} from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as elb from '@aws-sdk/client-elastic-load-balancing-v2';
// eslint-disable-next-line import/no-extraneous-dependencies
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- mapper

const V2 = 'AWS::ElasticLoadBalancingV2::';
export const TG = `${V2}TargetGroup`;
export const LB = `${V2}LoadBalancer`;
export const LISTENER = `${V2}Listener`;
export const RULE = `${V2}ListenerRule`;
export const LCERT = `${V2}ListenerCertificate`;
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const EIP = 'AWS::EC2::EIP';
const JUDGED = [TG, LB, LISTENER, RULE, LCERT];
const PREREQ = [VPC, SUBNET, SG, EIP];
const TYPES = [...JUDGED, ...PREREQ];

/** 呼び出し時に置き換える占位（toApiInput は接続を持たないので、アカウントや作ったリソースの ID はここで止めておく）。 */
export const TOKEN = {
  account: '<<account>>',
  region: '<<region>>',
  cert: '<<cert>>',
  vpc: '<<vpc>>',
  ref: (id: string) => `<<ref:${id}>>`,
  att: (id: string, attr: string) => `<<att:${id}.${attr}>>`,
  name: (id: string) => `<<name:${id}>>`,
  subnet: (lit: string) => `<<subnet:${lit}>>`,
  sg: (lit: string) => `<<sg:${lit}>>`,
};
const TOKEN_RE = /<<(account|region|cert|vpc|ref|att|name|subnet|sg):?([^>]*)>>/g;
export const STACK_NAME = 'cdkpf-emu';

/** ベンチの既定 VPC の直書き（bench/verify-rule.sh の localize_vpc と同じ集合）。 */
export const BENCH_VPC = 'vpc-4331593e';
export const BENCH_SUBNETS = ['subnet-2e0a500f', 'subnet-ab11fde7', 'subnet-7f91c820'];
export const BENCH_SG = 'sg-7d699f61';
/** ベンチの既定サブネットの AZ ID（use1-az2 / az4 / az6）。エミュレータの us-east-1 では b / d / f。 */
const BENCH_AZ = ['b', 'd', 'f'];
const AZS = ['a', 'b', 'c', 'd', 'e', 'f'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

type Resources = Record<string, any>;

const PSEUDO: Record<string, string> = {
  'AWS::Region': TOKEN.region,
  'AWS::AccountId': TOKEN.account,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': STACK_NAME,
};

/** GetAtt で写せる属性（リソースタイプ -> 属性）。 */
const ATTRS: Record<string, readonly string[]> = {
  [TG]: ['TargetGroupArn', 'TargetGroupName', 'TargetGroupFullName'],
  [LB]: ['LoadBalancerArn', 'DNSName', 'CanonicalHostedZoneID', 'LoadBalancerName', 'LoadBalancerFullName'],
  [LISTENER]: ['ListenerArn'],
  [RULE]: ['RuleArn'],
  [VPC]: ['VpcId', 'CidrBlock'],
  [SUBNET]: ['SubnetId'],
  [SG]: ['GroupId', 'VpcId'],
  [EIP]: ['AllocationId', 'PublicIp'],
};

function refToken(id: string, res: Resources, where: string): string {
  if (PSEUDO[id] !== undefined) return PSEUDO[id];
  const t = res[id]?.Type;
  if (!t) throw new MapperError(`${where}: Ref to ${id} (not a resource)`);
  if (t === LCERT) throw new MapperError(`${where}: Ref to ${id} (${t}) is not mapped`);
  return TOKEN.ref(id);
}

function attToken(id: string, attr: string, res: Resources, where: string): string {
  const t = res[id]?.Type;
  if (!t || !(ATTRS[t] ?? []).includes(attr)) throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} is not mapped`);
  return TOKEN.att(id, attr);
}

const CERT_SSM = /^\{\{resolve:ssm:\/cdkpf\/fixtures\/acm\/[^}]+\}\}$/;

function literal(v: string, where: string): string {
  if (CERT_SSM.test(v)) return TOKEN.cert;
  if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
  if (v === BENCH_VPC) return TOKEN.vpc;
  if (BENCH_SUBNETS.includes(v)) return TOKEN.subnet(v);
  if (v === BENCH_SG) return TOKEN.sg(v);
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

type Conv = (v: unknown, res: Resources, where: string) => unknown;
const S: Conv = (v, res, w) => str(v, res, w);
const N: Conv = (v, _r, w) => num(v, w);
const B: Conv = (v, _r, w) => bool(v, w);
/** CloudFormation が文字列として送る値（数値リテラルは文字列にする: 属性の Value、HealthCheckPort）。 */
const SN: Conv = (v, res, w) => (typeof v === 'number' || typeof v === 'boolean' ? String(v) : str(v, res, w));
const L = (c: Conv): Conv => (v, res, w) => {
  if (!Array.isArray(v)) throw new MapperError(`${w}: not a list`);
  return v.map((x, i) => c(x, res, `${w}[${i}]`));
};
const M = (c: Conv): Conv => (v, res, w) => {
  if (!isObj(v)) throw new MapperError(`${w}: not a map`);
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, c(x, res, `${w}.${k}`)]));
};
const O = (fields: Record<string, Conv>): Conv => (v, res, w) => {
  if (!isObj(v)) throw new MapperError(`${w}: not an object`);
  only(v, Object.keys(fields), w);
  const out: Record<string, unknown> = {};
  for (const [k, c] of Object.entries(fields)) if (v[k] !== undefined) out[k] = c(v[k], res, `${w}.${k}`);
  return out;
};

const TAGS = L(O({ Key: S, Value: S }));
export const ATTRIBUTES = L(O({ Key: S, Value: SN }));
const CERTS = L(O({ CertificateArn: S }));
const ACTION = O({
  Type: S,
  Order: N,
  TargetGroupArn: S,
  ForwardConfig: O({
    TargetGroups: L(O({ TargetGroupArn: S, Weight: N })),
    TargetGroupStickinessConfig: O({ Enabled: B, DurationSeconds: N }),
  }),
  RedirectConfig: O({ Protocol: S, Port: S, Host: S, Path: S, Query: S, StatusCode: S }),
  FixedResponseConfig: O({ StatusCode: S, ContentType: S, MessageBody: S }),
  AuthenticateCognitoConfig: O({
    UserPoolArn: S, UserPoolClientId: S, UserPoolDomain: S, SessionCookieName: S, Scope: S, SessionTimeout: N,
    AuthenticationRequestExtraParams: M(S), OnUnauthenticatedRequest: S,
  }),
  AuthenticateOidcConfig: O({
    Issuer: S, AuthorizationEndpoint: S, TokenEndpoint: S, UserInfoEndpoint: S, ClientId: S, ClientSecret: S, SessionCookieName: S,
    Scope: S, SessionTimeout: N, AuthenticationRequestExtraParams: M(S), OnUnauthenticatedRequest: S, UseExistingClientSecret: B,
  }),
  JwtValidationConfig: O({ JwksEndpoint: S, Issuer: S, AdditionalClaims: L(O({ Format: S, Name: S, Values: L(S) })) }),
});
const VALUES_REGEX = { Values: L(S), RegexValues: L(S) };
const CONDITION = O({
  Field: S,
  Values: L(S),
  RegexValues: L(S),
  HostHeaderConfig: O(VALUES_REGEX),
  PathPatternConfig: O(VALUES_REGEX),
  HttpHeaderConfig: O({ HttpHeaderName: S, ...VALUES_REGEX }),
  QueryStringConfig: O({ Values: L(O({ Key: S, Value: S })) }),
  HttpRequestMethodConfig: O({ Values: L(S) }),
  SourceIpConfig: O({ Values: L(S), IpAddressType: S }),
});
const REWRITES = O({ Rewrites: L(O({ Regex: S, Replace: S })) });
const TRANSFORM = O({ Type: S, HostHeaderRewriteConfig: REWRITES, UrlRewriteConfig: REWRITES });

/** 判定するリソースの、CloudFormation のプロパティ -> 呼び出しの入力。 */
export interface Step {
  readonly id: string;
  readonly type: string;
  /** ELBv2 なら true。前提リソースの拒否は inconclusive にする。 */
  readonly judged: boolean;
  /** Create* / AddListenerCertificates / 前提リソースの作成の入力。 */
  readonly input: Record<string, any>;
  /** Modify*Attributes の Attributes（テンプレートに書いてあるときだけ）。 */
  readonly attributes?: { Key: string; Value: string }[];
  /** RegisterTargets の Targets。 */
  readonly targets?: Record<string, any>[];
  /** SetSecurityGroups（LoadBalancer の EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic）。 */
  readonly setSecurityGroups?: Record<string, any>;
}

function conv(p: Record<string, any>, spec: Record<string, Conv>, res: Resources, where: string): Record<string, any> {
  const out: Record<string, any> = {};
  for (const [k, c] of Object.entries(spec)) if (p[k] !== undefined) out[k] = c(p[k], res, `${where}.${k}`);
  return out;
}

function mapJudged(id: string, type: string, p: Record<string, any>, res: Resources): Step {
  const w = `${id}.Properties`;
  switch (type) {
    case TG: {
      const spec = {
        Protocol: S, ProtocolVersion: S, Port: N, VpcId: S, HealthCheckProtocol: S, HealthCheckPort: SN, HealthCheckEnabled: B,
        HealthCheckPath: S, HealthCheckIntervalSeconds: N, HealthCheckTimeoutSeconds: N, HealthyThresholdCount: N, UnhealthyThresholdCount: N,
        Matcher: O({ HttpCode: S, GrpcCode: S }), TargetType: S, Tags: TAGS, IpAddressType: S, TargetControlPort: N,
      };
      only(p, ['Name', 'TargetGroupAttributes', 'Targets', ...Object.keys(spec)], w);
      return {
        id, type, judged: true,
        input: { Name: p.Name === undefined ? TOKEN.name(id) : str(p.Name, res, `${w}.Name`), ...conv(p, spec, res, w) },
        ...(p.TargetGroupAttributes === undefined ? {} : { attributes: ATTRIBUTES(p.TargetGroupAttributes, res, `${w}.TargetGroupAttributes`) as any }),
        ...(p.Targets === undefined ? {} : { targets: L(O({ Id: S, Port: N, AvailabilityZone: S, QuicServerId: S }))(p.Targets, res, `${w}.Targets`) as any }),
      };
    }
    case LB: {
      const spec = {
        Type: S, Scheme: S, Subnets: L(S), SecurityGroups: L(S), IpAddressType: S, Tags: TAGS, EnablePrefixForIpv6SourceNat: S,
        SubnetMappings: L(O({ SubnetId: S, AllocationId: S, PrivateIPv4Address: S, IPv6Address: S, SourceNatIpv6Prefix: S })),
      };
      only(p, ['Name', 'LoadBalancerAttributes', 'Ipv4IpamPoolId', 'EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic', ...Object.keys(spec)], w);
      const input: Record<string, any> = { Name: p.Name === undefined ? TOKEN.name(id) : str(p.Name, res, `${w}.Name`), ...conv(p, spec, res, w) };
      if (p.Ipv4IpamPoolId !== undefined) input.IpamPools = { Ipv4IpamPoolId: str(p.Ipv4IpamPoolId, res, `${w}.Ipv4IpamPoolId`) };
      const enforce = p.EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic;
      return {
        id, type, judged: true, input,
        ...(p.LoadBalancerAttributes === undefined ? {} : { attributes: ATTRIBUTES(p.LoadBalancerAttributes, res, `${w}.LoadBalancerAttributes`) as any }),
        ...(enforce === undefined ? {} : {
          setSecurityGroups: {
            LoadBalancerArn: TOKEN.ref(id),
            SecurityGroups: input.SecurityGroups ?? [],
            EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic: str(enforce, res, `${w}.EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic`),
          },
        }),
      };
    }
    case LISTENER: {
      const spec = {
        LoadBalancerArn: S, Protocol: S, Port: N, SslPolicy: S, Certificates: CERTS, DefaultActions: L(ACTION), AlpnPolicy: L(S), Tags: TAGS,
        MutualAuthentication: O({ Mode: S, TrustStoreArn: S, IgnoreClientCertificateExpiry: B, AdvertiseTrustStoreCaNames: S }),
      };
      only(p, ['ListenerAttributes', ...Object.keys(spec)], w);
      return {
        id, type, judged: true, input: conv(p, spec, res, w),
        ...(p.ListenerAttributes === undefined ? {} : { attributes: ATTRIBUTES(p.ListenerAttributes, res, `${w}.ListenerAttributes`) as any }),
      };
    }
    case RULE: {
      const spec = { ListenerArn: S, Priority: N, Conditions: L(CONDITION), Actions: L(ACTION), Transforms: L(TRANSFORM), Tags: TAGS };
      only(p, Object.keys(spec), w);
      return { id, type, judged: true, input: conv(p, spec, res, w) };
    }
    default: { // LCERT
      const spec = { ListenerArn: S, Certificates: CERTS };
      only(p, Object.keys(spec), w);
      return { id, type, judged: true, input: conv(p, spec, res, w) };
    }
  }
}

function mapPrereq(id: string, type: string, p: Record<string, any>, res: Resources): Step {
  const w = `${id}.Properties`;
  const spec: Record<string, Conv> = type === VPC ? { CidrBlock: S }
    : type === SUBNET ? { VpcId: S, CidrBlock: S, AvailabilityZone: S, Ipv6CidrBlock: S }
      : type === SG ? { GroupDescription: S, GroupName: S, VpcId: S }
        : { Domain: S };
  only(p, Object.keys(spec), w);
  return { id, type, judged: false, input: conv(p, spec, res, w) };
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
  const others = Object.keys(res).filter((k) => !TYPES.includes(res[k]?.Type));
  if (others.length) throw new MapperError(`resources not mapped: ${others.map((k) => `${k} (${res[k]?.Type})`).join(', ')}`);
  if (!Object.values(res).some((r: any) => JUDGED.includes(r.Type))) throw new MapperError('no AWS::ElasticLoadBalancingV2 resource in the template');
  return order(res).map((id): Step => {
    const r = res[id];
    only(r, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], id);
    const p = r.Properties ?? {};
    if (!isObj(p)) throw new MapperError(`${id}.Properties: not an object`);
    return JUDGED.includes(r.Type) ? mapJudged(id, r.Type, p, res) : mapPrereq(id, r.Type, p, res);
  });
}

// ---------------------------------------------------------------- emulator call

interface Clients { elb: elb.ElasticLoadBalancingV2Client; ec2: EC2Client; acm: ACMClient; sts: STSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      elb: new elb.ElasticLoadBalancingV2Client(clientConfig(conn)),
      ec2: new EC2Client(clientConfig(conn)),
      acm: new ACMClient(clientConfig(conn)),
      sts: new STSClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

/** 接続ごとに 1 度だけ作るもの: アカウント、既定 VPC の代わり（サブネット 3 つと default グループ）、取り込んだ証明書。 */
interface Shared { account: string; vpc: string; subnets: Record<string, string>; sg: string; cert: string }
const shared = new WeakMap<EmulatorConnection, Promise<Shared>>();

/** 自己署名証明書（openssl で作る。ワイルドカードの SAN はベンチの wildcard 証明書に合わせる）。 */
function selfSigned(): { cert: Buffer; key: Buffer } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cdkpf-elbv2-cert-'));
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem'),
      '-days', '30', '-subj', '/CN=cdkpf.example.com', '-addext', 'subjectAltName=DNS:cdkpf.example.com,DNS:*.example.com'], { stdio: 'ignore' });
    return { cert: fs.readFileSync(path.join(dir, 'c.pem')), key: fs.readFileSync(path.join(dir, 'k.pem')) };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function setup(conn: EmulatorConnection): Promise<Shared> {
  let a = shared.get(conn);
  if (!a) {
    a = (async () => {
      const c = clients(conn);
      const account = (await c.sts.send(new GetCallerIdentityCommand({}))).Account!;
      const vpc = (await c.ec2.send(new CreateVpcCommand({ CidrBlock: '172.31.0.0/16', AmazonProvidedIpv6CidrBlock: true }))).Vpc!.VpcId!;
      let v6: string | undefined;
      for (let i = 0; i < 20 && !v6; i++) {
        const d = await c.ec2.send(new DescribeVpcsCommand({ VpcIds: [vpc] }));
        v6 = d.Vpcs?.[0]?.Ipv6CidrBlockAssociationSet?.find((x) => x.Ipv6CidrBlockState?.State === 'associated')?.Ipv6CidrBlock;
        if (!v6) await sleep(250);
      }
      if (!v6) throw new Error('the stand-in default VPC got no IPv6 CIDR');
      // 既定 VPC にはインターネットゲートウェイが付いている（無いと internet-facing の LB が InvalidSubnet になる）
      const igw = (await c.ec2.send(new CreateInternetGatewayCommand({}))).InternetGateway!.InternetGatewayId!;
      await c.ec2.send(new AttachInternetGatewayCommand({ InternetGatewayId: igw, VpcId: vpc }));
      const subnets: Record<string, string> = {};
      for (const [i, lit] of BENCH_SUBNETS.entries()) {
        const ipv6 = i === 0 ? { Ipv6CidrBlock: v6.replace(/::\/56$/, '::/64') } : {};
        subnets[lit] = (await c.ec2.send(new CreateSubnetCommand({
          VpcId: vpc, CidrBlock: `172.31.${i * 16}.0/20`, AvailabilityZone: `${conn.region}${BENCH_AZ[i]}`, ...ipv6,
        }))).Subnet!.SubnetId!;
      }
      const sg = (await c.ec2.send(new DescribeSecurityGroupsCommand({ Filters: [{ Name: 'vpc-id', Values: [vpc] }, { Name: 'group-name', Values: ['default'] }] })))
        .SecurityGroups![0].GroupId!;
      const pem = selfSigned();
      const cert = (await c.acm.send(new ImportCertificateCommand({ Certificate: pem.cert, PrivateKey: pem.key }))).CertificateArn!;
      return { account, vpc, subnets, sg, cert };
    })().catch((e) => { shared.delete(conn); throw e; });
    shared.set(conn, a);
  }
  return a;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rand = () => randomBytes(5).toString('hex');

interface Made { refs: Record<string, string>; atts: Record<string, string>; names: Record<string, string> }

export function substitute(v: unknown, conn: { region: string }, sh: Shared, made: Made): any {
  if (typeof v === 'string') {
    return v.replace(TOKEN_RE, (m: string, kind: string, arg: string) => {
      switch (kind) {
        case 'account': return sh.account;
        case 'region': return conn.region;
        case 'cert': return sh.cert;
        case 'vpc': return sh.vpc;
        case 'subnet': return sh.subnets[arg] ?? m;
        case 'sg': return sh.sg;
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
export function maskIds(message: string, made: Made, sh?: Shared): string {
  const pairs: [string, string][] = [
    ...Object.entries(made.refs).map(([k, v]): [string, string] => [v, `<${k}>`]),
    ...Object.entries(made.atts).map(([k, v]): [string, string] => [v, `<${k}>`]),
    ...Object.entries(made.names).map(([k, v]): [string, string] => [v, `<name:${k}>`]),
    ...(sh ? [[sh.vpc, '<vpc>'], [sh.sg, '<sg>'], [sh.cert, '<cert>'], ...Object.entries(sh.subnets).map(([k, v]): [string, string] => [v, `<${k}>`])] as [string, string][] : []),
  ].filter(([v]) => typeof v === 'string' && v.length > 3).sort((a, b) => b[0].length - a[0].length);
  let m = message;
  for (const [v, label] of pairs) m = m.split(v).join(label);
  return m;
}

// ---- 往復の比較用の正規化（送る入力は変えない）

const byOrder = (xs: any[]) => (xs.every((x) => typeof x?.Order === 'number') ? [...xs].sort((a, b) => a.Order - b.Order) : xs);
/** 送ったアクションの見え方: ForwardConfig の TargetGroups は ARN 順に（サービスは並べ替えて返す）。 */
export function actionView(a: any): any {
  const v = clone(a);
  if (v.ForwardConfig?.TargetGroups) v.ForwardConfig.TargetGroups.sort((x: any, y: any) => String(x.TargetGroupArn).localeCompare(String(y.TargetGroupArn)));
  return v;
}
export const actionsView = (xs: any[] | undefined) => byOrder((xs ?? []).map(actionView));

/** 属性の比較: 送ったキーごとの最後の値が、Describe の同じキーで戻るか。 */
export function attributeMismatches(sent: { Key: string; Value: string }[], got: { Key?: string; Value?: string }[], where: string): string[] {
  const last = new Map(sent.map((a) => [a.Key, a.Value]));
  const out: string[] = [];
  for (const [k, v] of last) {
    const g = got.find((x) => x.Key === k);
    if (!g) out.push(`${where}: attribute ${k} missing in Describe*Attributes`);
    else if (g.Value !== v) out.push(`${where}: attribute ${k} submitted ${JSON.stringify(v)} != returned ${JSON.stringify(g.Value)}`);
  }
  return out;
}

const NOT_IN_DESCRIBE = ['Tags'];
function strip(input: Record<string, any>, extra: string[] = []): Record<string, any> {
  const v = clone(input);
  for (const k of [...NOT_IN_DESCRIBE, ...extra]) delete v[k];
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
  } catch (e) {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage: 'account', errorCode: se?.code ?? '', errorMessage: se?.message ?? String((e as any)?.message ?? e) };
  }
  const made: Made = { refs: {}, atts: {}, names: {} };
  const inconclusive = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: maskIds(se?.message ?? String(e?.message ?? e), made, sh) };
  };
  const rejected = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return inconclusive(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', stage, errorCode: se.code, errorMessage: maskIds(se.message, made, sh) };
  };
  const lbs: string[] = [];
  const tgs: string[] = [];
  const ec2Cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  const reads: (() => Promise<void>)[] = [];
  try {
    for (const s of steps) {
      if (s.type === TG || s.type === LB) made.names[s.id] = `cdkpf-${rand()}`;
      const input = substitute(s.input, conn, sh, made);
      // ---- 前提リソース
      if (!s.judged) {
        try {
          if (s.type === VPC) {
            const id = (await c.ec2.send(new CreateVpcCommand(input as any))).Vpc!.VpcId!;
            ec2Cleanup.push(() => c.ec2.send(new DeleteVpcCommand({ VpcId: id })));
            made.refs[s.id] = id;
            Object.assign(made.atts, { [`${s.id}.VpcId`]: id, [`${s.id}.CidrBlock`]: input.CidrBlock });
          } else if (s.type === SUBNET) {
            const id = (await c.ec2.send(new CreateSubnetCommand(input as any))).Subnet!.SubnetId!;
            ec2Cleanup.push(() => c.ec2.send(new DeleteSubnetCommand({ SubnetId: id })));
            made.refs[s.id] = id;
            made.atts[`${s.id}.SubnetId`] = id;
          } else if (s.type === SG) {
            const id = (await c.ec2.send(new CreateSecurityGroupCommand({
              GroupName: input.GroupName ?? `${STACK_NAME}-${s.id}-${rand()}`, Description: input.GroupDescription, VpcId: input.VpcId,
            }))).GroupId!;
            ec2Cleanup.push(() => c.ec2.send(new DeleteSecurityGroupCommand({ GroupId: id })));
            made.refs[s.id] = id;
            Object.assign(made.atts, { [`${s.id}.GroupId`]: id, [`${s.id}.VpcId`]: input.VpcId ?? '' });
          } else {
            const r = await c.ec2.send(new AllocateAddressCommand({ Domain: (input.Domain ?? 'vpc') as any }));
            ec2Cleanup.push(() => c.ec2.send(new ReleaseAddressCommand({ AllocationId: r.AllocationId })));
            made.refs[s.id] = r.PublicIp!;
            Object.assign(made.atts, { [`${s.id}.AllocationId`]: r.AllocationId!, [`${s.id}.PublicIp`]: r.PublicIp! });
          }
        } catch (e) {
          return inconclusive(`${s.id} prerequisite`, e);
        }
        continue;
      }
      // ---- ELBv2
      const short = s.type.slice(V2.length);
      if (s.type === TG) {
        let tg: elb.TargetGroup;
        try {
          tg = (await c.elb.send(new elb.CreateTargetGroupCommand(input as any))).TargetGroups![0];
        } catch (e) { return rejected(`${s.id} CreateTargetGroup`, e); }
        tgs.push(tg.TargetGroupArn!);
        made.refs[s.id] = tg.TargetGroupArn!;
        Object.assign(made.atts, {
          [`${s.id}.TargetGroupArn`]: tg.TargetGroupArn!, [`${s.id}.TargetGroupName`]: tg.TargetGroupName!,
          [`${s.id}.TargetGroupFullName`]: tg.TargetGroupArn!.split(':').pop()!,
        });
        const attrs = s.attributes && substitute(s.attributes, conn, sh, made);
        if (attrs?.length) {
          try {
            await c.elb.send(new elb.ModifyTargetGroupAttributesCommand({ TargetGroupArn: tg.TargetGroupArn, Attributes: attrs }));
          } catch (e) { return rejected(`${s.id} ModifyTargetGroupAttributes`, e); }
        }
        const targets = s.targets && substitute(s.targets, conn, sh, made);
        if (targets?.length) {
          try {
            await c.elb.send(new elb.RegisterTargetsCommand({ TargetGroupArn: tg.TargetGroupArn, Targets: targets }));
          } catch (e) { return rejected(`${s.id} RegisterTargets`, e); }
        }
        reads.push(async () => {
          const d = (await c.elb.send(new elb.DescribeTargetGroupsCommand({ TargetGroupArns: [tg.TargetGroupArn!] }))).TargetGroups![0];
          const sent = strip(input);
          sent.TargetGroupName = sent.Name;
          delete sent.Name;
          mismatches.push(...subsetMismatches(canonicalJson(sent), canonicalJson(d), `${s.id}.`));
          if (attrs?.length) {
            const got = (await c.elb.send(new elb.DescribeTargetGroupAttributesCommand({ TargetGroupArn: tg.TargetGroupArn }))).Attributes ?? [];
            mismatches.push(...attributeMismatches(attrs, got, s.id));
          }
          if (targets?.length) {
            const got = (await c.elb.send(new elb.DescribeTargetHealthCommand({ TargetGroupArn: tg.TargetGroupArn }))).TargetHealthDescriptions ?? [];
            for (const t of targets) {
              if (!got.some((g) => g.Target?.Id === t.Id && (t.Port === undefined || g.Target?.Port === t.Port))) mismatches.push(`${s.id}: target ${t.Id} missing in DescribeTargetHealth`);
            }
          }
        });
        continue;
      }
      if (s.type === LB) {
        if (s.input.Name !== TOKEN.name(s.id)) await deleteLbByName(c, input.Name);
        let lb: elb.LoadBalancer;
        try {
          lb = (await c.elb.send(new elb.CreateLoadBalancerCommand(input as any))).LoadBalancers![0];
        } catch (e) { return rejected(`${s.id} CreateLoadBalancer`, e); }
        lbs.push(lb.LoadBalancerArn!);
        made.refs[s.id] = lb.LoadBalancerArn!;
        Object.assign(made.atts, {
          [`${s.id}.LoadBalancerArn`]: lb.LoadBalancerArn!, [`${s.id}.DNSName`]: lb.DNSName ?? '', [`${s.id}.CanonicalHostedZoneID`]: lb.CanonicalHostedZoneId ?? '',
          [`${s.id}.LoadBalancerName`]: lb.LoadBalancerName!, [`${s.id}.LoadBalancerFullName`]: lb.LoadBalancerArn!.split(':loadbalancer/').pop()!,
        });
        const attrs = s.attributes && substitute(s.attributes, conn, sh, made);
        if (attrs?.length) {
          try {
            await c.elb.send(new elb.ModifyLoadBalancerAttributesCommand({ LoadBalancerArn: lb.LoadBalancerArn, Attributes: attrs }));
          } catch (e) { return rejected(`${s.id} ModifyLoadBalancerAttributes`, e); }
        }
        const ssg = s.setSecurityGroups && substitute(s.setSecurityGroups, conn, sh, made);
        if (ssg) {
          try {
            await c.elb.send(new elb.SetSecurityGroupsCommand(ssg));
          } catch (e) { return rejected(`${s.id} SetSecurityGroups`, e); }
        }
        reads.push(async () => {
          const d = (await c.elb.send(new elb.DescribeLoadBalancersCommand({ LoadBalancerArns: [lb.LoadBalancerArn!] }))).LoadBalancers![0];
          const sent: Record<string, any> = { LoadBalancerName: input.Name, Type: input.Type, Scheme: input.Scheme, IpAddressType: input.IpAddressType };
          const got: Record<string, any> = { LoadBalancerName: d.LoadBalancerName, Type: d.Type, Scheme: d.Scheme, IpAddressType: d.IpAddressType };
          const subnets = [...(input.Subnets ?? []), ...(input.SubnetMappings ?? []).map((m: any) => m.SubnetId)];
          if (subnets.length) { sent.Subnets = [...subnets].sort(); got.Subnets = (d.AvailabilityZones ?? []).map((z) => z.SubnetId).sort(); }
          if (input.SecurityGroups?.length) { sent.SecurityGroups = [...input.SecurityGroups].sort(); got.SecurityGroups = [...(d.SecurityGroups ?? [])].sort(); }
          mismatches.push(...subsetMismatches(canonicalJson(sent), canonicalJson(got), `${s.id}.`));
          if (attrs?.length) {
            const g = (await c.elb.send(new elb.DescribeLoadBalancerAttributesCommand({ LoadBalancerArn: lb.LoadBalancerArn }))).Attributes ?? [];
            mismatches.push(...attributeMismatches(attrs, g, s.id));
          }
        });
        continue;
      }
      if (s.type === LISTENER) {
        let l: elb.Listener;
        try {
          l = (await c.elb.send(new elb.CreateListenerCommand(input as any))).Listeners![0];
        } catch (e) { return rejected(`${s.id} CreateListener`, e); }
        made.refs[s.id] = l.ListenerArn!;
        made.atts[`${s.id}.ListenerArn`] = l.ListenerArn!;
        const attrs = s.attributes && substitute(s.attributes, conn, sh, made);
        if (attrs?.length) {
          try {
            await c.elb.send(new elb.ModifyListenerAttributesCommand({ ListenerArn: l.ListenerArn, Attributes: attrs }));
          } catch (e) { return rejected(`${s.id} ModifyListenerAttributes`, e); }
        }
        reads.push(async () => {
          const d = (await c.elb.send(new elb.DescribeListenersCommand({ ListenerArns: [l.ListenerArn!] }))).Listeners![0];
          const sent = strip(input, ['DefaultActions', 'Certificates']);
          mismatches.push(...subsetMismatches(canonicalJson(sent), canonicalJson(d), `${s.id}.`));
          mismatches.push(...subsetMismatches(canonicalJson(actionsView(input.DefaultActions)), canonicalJson(actionsView(d.DefaultActions)), `${s.id}.DefaultActions`));
          for (const cert of input.Certificates ?? []) {
            if (!(d.Certificates ?? []).some((x) => x.CertificateArn === cert.CertificateArn)) mismatches.push(`${s.id}: certificate ${maskIds(cert.CertificateArn, made, sh)} missing in DescribeListeners`);
          }
          if (attrs?.length) {
            const g = (await c.elb.send(new elb.DescribeListenerAttributesCommand({ ListenerArn: l.ListenerArn }))).Attributes ?? [];
            mismatches.push(...attributeMismatches(attrs, g, s.id));
          }
        });
        continue;
      }
      if (s.type === RULE) {
        let r: elb.Rule;
        try {
          r = (await c.elb.send(new elb.CreateRuleCommand(input as any))).Rules![0];
        } catch (e) { return rejected(`${s.id} CreateRule`, e); }
        made.refs[s.id] = r.RuleArn!;
        made.atts[`${s.id}.RuleArn`] = r.RuleArn!;
        reads.push(async () => {
          const d = (await c.elb.send(new elb.DescribeRulesCommand({ RuleArns: [r.RuleArn!] }))).Rules![0];
          const sent = strip(input, ['ListenerArn', 'Actions']);
          if (sent.Priority !== undefined) sent.Priority = String(sent.Priority);
          mismatches.push(...subsetMismatches(canonicalJson(sent), canonicalJson(d), `${s.id}.`));
          mismatches.push(...subsetMismatches(canonicalJson(actionsView(input.Actions)), canonicalJson(actionsView(d.Actions)), `${s.id}.Actions`));
        });
        continue;
      }
      // LCERT
      try {
        await c.elb.send(new elb.AddListenerCertificatesCommand(input as any));
      } catch (e) { return rejected(`${s.id} ${short === 'ListenerCertificate' ? 'AddListenerCertificates' : short}`, e); }
      reads.push(async () => {
        const got = (await c.elb.send(new elb.DescribeListenerCertificatesCommand({ ListenerArn: input.ListenerArn }))).Certificates ?? [];
        for (const cert of input.Certificates ?? []) {
          if (!got.some((x) => x.CertificateArn === cert.CertificateArn)) mismatches.push(`${s.id}: certificate ${maskIds(cert.CertificateArn, made, sh)} missing in DescribeListenerCertificates`);
        }
      });
    }
    for (const r of reads) {
      try {
        await r();
      } catch (e) {
        return inconclusive('describe', e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches.map((m) => maskIds(m, made, sh)) };
  } finally {
    for (const arn of lbs.reverse()) await c.elb.send(new elb.DeleteLoadBalancerCommand({ LoadBalancerArn: arn })).catch(() => undefined);
    for (const arn of tgs) {
      for (let i = 0; i < 20; i++) {
        const ok = await c.elb.send(new elb.DeleteTargetGroupCommand({ TargetGroupArn: arn })).then(() => true, (e) => !/ResourceInUse/.test(String(e?.name ?? '')));
        if (ok) break;
        await sleep(250);
      }
    }
    for (const f of ec2Cleanup.reverse()) {
      for (let i = 0; i < 10; i++) {
        const ok = await f().then(() => true, (e) => !/DependencyViolation|InvalidIPAddress\.InUse|AuthFailure/.test(String(e?.name ?? e?.Code ?? '')));
        if (ok) break;
        await sleep(250);
      }
    }
  }
}

/** 名前を書いた LoadBalancer は、前の呼び出しの残りがあれば消してから作る（本物は同じ設定なら既存を返す）。 */
async function deleteLbByName(c: Clients, name: string): Promise<void> {
  const d = await c.elb.send(new elb.DescribeLoadBalancersCommand({ Names: [name] })).catch(() => undefined);
  for (const lb of d?.LoadBalancers ?? []) await c.elb.send(new elb.DeleteLoadBalancerCommand({ LoadBalancerArn: lb.LoadBalancerArn })).catch(() => undefined);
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
const ATTR_KEY: Record<string, string> = { [TG]: 'TargetGroupAttributes', [LB]: 'LoadBalancerAttributes', [LISTENER]: 'ListenerAttributes' };

/**
 * ELBv2 のフィクスチャ全部に出てくる属性（Key, Value）をリソースタイプごとに集めたもの（pass も fail も、境界の両側が入っている）。
 * 文字列で型付けされた属性は検証が API の奥にしかないので、ここを広く当てるのがこのファミリーの本体。
 */
let harvested: Record<string, { Key: string; Value: string }[]> | undefined;
export function harvestAttributes(): Record<string, { Key: string; Value: string }[]> {
  if (harvested) return harvested;
  const out: Record<string, Map<string, { Key: string; Value: string }>> = { [TG]: new Map(), [LB]: new Map(), [LISTENER]: new Map() };
  const dir = path.join(__dirname, '..', '..', 'rules', 'elbv2');
  for (const rule of fs.existsSync(dir) ? fs.readdirSync(dir) : []) {
    const tdir = path.join(dir, rule, 'templates');
    for (const f of fs.existsSync(tdir) ? fs.readdirSync(tdir) : []) {
      let t: any;
      try { t = JSON.parse(fs.readFileSync(path.join(tdir, f), 'utf8')); } catch { continue; }
      for (const r of Object.values<any>(t?.Resources ?? {})) {
        const list = r?.Properties?.[ATTR_KEY[r?.Type]];
        if (!Array.isArray(list)) continue;
        for (const x of list) if (typeof x?.Key === 'string' && typeof x?.Value === 'string') out[r.Type].set(`${x.Key}=${x.Value}`, { Key: x.Key, Value: x.Value });
      }
    }
  }
  harvested = Object.fromEntries(Object.entries(out).map(([k, m]) => [k, [...m.values()]]));
  return harvested;
}

/** 既存の属性値の言い換え（数値なら境界の周り、真偽値なら綴りの崩れ、ほかは大文字・空）。 */
export function attributeValueVariants(v: string): string[] {
  if (/^-?\d+$/.test(v)) {
    const n = Number(v);
    return [...new Set([n - 1, n + 1, 0, -1, 1, 1000000].map(String)), '', '1.5', 'abc', ` ${v}`];
  }
  if (v === 'true' || v === 'false') return ['TRUE', 'True', '1', '0', 'yes', '', v === 'true' ? 'false' : 'true'];
  return ['', v.toUpperCase(), `${v}x`, ` ${v}`, 'off', 'on'];
}

function* gAttributes(template: any, id: string): Iterable<Mutant> {
  const r = template.Resources[id];
  const key = ATTR_KEY[r.Type];
  if (!key) return;
  const props: Props = r.Properties ?? {};
  const list: any[] = Array.isArray(props[key]) ? props[key] : [];
  const kind = `${r.Type.slice(V2.length)}.attr`;
  const put = (k: string, l: any[]): Mutant => [k, withProps(template, id, { ...props, [key]: l })];
  for (let i = 0; i < list.length; i++) {
    const x = list[i];
    if (typeof x?.Value === 'string') {
      for (const v of attributeValueVariants(x.Value)) { const l = clone(list); l[i].Value = v; yield put(`${kind}-value`, l); }
    }
    if (typeof x?.Key === 'string') {
      for (const k of [x.Key.toUpperCase(), `${x.Key}x`, x.Key.replace(/\./g, '_')]) { const l = clone(list); l[i].Key = k; yield put(`${kind}-key`, l); }
    }
    { const l = clone(list); l.splice(i, 1); yield put(`${kind}-omission`, l); }
    yield put(`${kind}-duplicate`, [...clone(list), clone(x)]);
  }
  for (const h of harvestAttributes()[r.Type] ?? []) {
    const l = clone(list).filter((x: any) => x?.Key !== h.Key);
    yield put(`${kind}-harvested`, [...l, clone(h)]);
  }
  yield put(`${kind}-empty`, []);
}

const TGARN = (tg: string) => ({ Ref: tg });

/** アクションの置き換え候補（リスナーの DefaultActions / ルールの Actions）。 */
function actionVariants(tgs: string[]): any[] {
  const tg = tgs[0];
  const fwd = tg ? [
    { Type: 'forward', TargetGroupArn: TGARN(tg) },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg) }] } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg), Weight: 0 }] } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg), Weight: 999 }] } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg), Weight: 1000 }] } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg), Weight: -1 }] } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg) }], TargetGroupStickinessConfig: { Enabled: true, DurationSeconds: 1 } } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg) }], TargetGroupStickinessConfig: { Enabled: true, DurationSeconds: 0 } } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg) }], TargetGroupStickinessConfig: { Enabled: true, DurationSeconds: 604800 } } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg) }], TargetGroupStickinessConfig: { Enabled: true, DurationSeconds: 604801 } } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg) }], TargetGroupStickinessConfig: { Enabled: true } } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg) }], TargetGroupStickinessConfig: { Enabled: false, DurationSeconds: 10 } } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg) }, { TargetGroupArn: TGARN(tg) }] } },
    { Type: 'forward', TargetGroupArn: TGARN(tg), ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg) }] } },
    { Type: 'forward', ForwardConfig: { TargetGroups: [] } },
    { Type: 'forward' },
    { Type: 'Forward', TargetGroupArn: TGARN(tg) },
  ] : [];
  return [
    ...fwd,
    ...tgs.slice(1).map((t) => ({ Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg), Weight: 1 }, { TargetGroupArn: TGARN(t), Weight: 1 }] } })),
    ...tgs.slice(1).map((t) => ({ Type: 'forward', ForwardConfig: { TargetGroups: [{ TargetGroupArn: TGARN(tg) }, { TargetGroupArn: TGARN(t) }] } })),
    ...['200', '404', '503', '199', '600', '2XX', ''].map((code) => ({ Type: 'fixed-response', FixedResponseConfig: { StatusCode: code } })),
    ...['text/plain', 'text/css', 'text/html', 'application/javascript', 'application/json', 'application/xml', 'text/xml', 'TEXT/PLAIN', 'image/png', '']
      .map((ct) => ({ Type: 'fixed-response', FixedResponseConfig: { StatusCode: '200', ContentType: ct } })),
    { Type: 'fixed-response', FixedResponseConfig: { StatusCode: '200', MessageBody: a(1024) } },
    { Type: 'fixed-response', FixedResponseConfig: { StatusCode: '200', MessageBody: a(1025) } },
    { Type: 'fixed-response' },
    { Type: 'fixed-response', RedirectConfig: { StatusCode: 'HTTP_301' } },
    ...[
      { StatusCode: 'HTTP_301' }, { StatusCode: 'HTTP_302' }, { StatusCode: 'HTTP_307' }, { StatusCode: '301' },
      { StatusCode: 'HTTP_301', Protocol: 'HTTPS' }, { StatusCode: 'HTTP_301', Protocol: 'HTTP' }, { StatusCode: 'HTTP_301', Protocol: 'https' },
      { StatusCode: 'HTTP_301', Protocol: '#{protocol}' }, { StatusCode: 'HTTP_301', Protocol: 'FTP' },
      { StatusCode: 'HTTP_301', Port: '443' }, { StatusCode: 'HTTP_301', Port: '0' }, { StatusCode: 'HTTP_301', Port: '65535' }, { StatusCode: 'HTTP_301', Port: '65536' },
      { StatusCode: 'HTTP_301', Port: '#{port}' }, { StatusCode: 'HTTP_301', Port: 'abc' },
      { StatusCode: 'HTTP_301', Host: 'example.com' }, { StatusCode: 'HTTP_301', Host: '#{host}' }, { StatusCode: 'HTTP_301', Host: '' }, { StatusCode: 'HTTP_301', Host: a(129) },
      { StatusCode: 'HTTP_301', Path: '/a' }, { StatusCode: 'HTTP_301', Path: 'a' }, { StatusCode: 'HTTP_301', Path: '/#{path}' }, { StatusCode: 'HTTP_301', Path: '#{path}' },
      { StatusCode: 'HTTP_301', Path: '' }, { StatusCode: 'HTTP_301', Path: `/${a(128)}` },
      { StatusCode: 'HTTP_301', Query: 'a=b' }, { StatusCode: 'HTTP_301', Query: '?a=b' }, { StatusCode: 'HTTP_301', Query: '#{query}' }, { StatusCode: 'HTTP_301', Query: a(129) },
      { StatusCode: 'HTTP_301', Protocol: '#{protocol}', Port: '#{port}', Host: '#{host}', Path: '/#{path}', Query: '#{query}' },
      {},
    ].map((rc) => ({ Type: 'redirect', RedirectConfig: rc })),
    { Type: 'redirect' },
    ...[
      {}, { SessionTimeout: 0 }, { SessionTimeout: 1 }, { SessionTimeout: 604800 }, { SessionTimeout: 604801 },
      { OnUnauthenticatedRequest: 'deny' }, { OnUnauthenticatedRequest: 'allow' }, { OnUnauthenticatedRequest: 'authenticate' }, { OnUnauthenticatedRequest: 'redirect' },
      { AuthenticationRequestExtraParams: { a: 'b' } },
      { AuthenticationRequestExtraParams: Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`k${i}`, 'v'])) },
      { AuthenticationRequestExtraParams: Object.fromEntries(Array.from({ length: 11 }, (_, i) => [`k${i}`, 'v'])) },
      { Scope: 'openid' }, { Scope: '' }, { SessionCookieName: 'c' }, { SessionCookieName: '' },
    ].map((x) => ({
      Type: 'authenticate-oidc', Order: 1,
      AuthenticateOidcConfig: {
        Issuer: 'https://idp.example.com', AuthorizationEndpoint: 'https://idp.example.com/authorize', TokenEndpoint: 'https://idp.example.com/token',
        UserInfoEndpoint: 'https://idp.example.com/userinfo', ClientId: 'c', ClientSecret: 's', ...x,
      },
    })),
    ...[
      { AuthorizationEndpoint: 'idp.example.com/authorize' }, { AuthorizationEndpoint: 'http://idp.example.com/authorize' }, { Issuer: 'http://idp.example.com' },
      { TokenEndpoint: 'https://idp.example.com:8443/token' }, { UserInfoEndpoint: '' },
    ].map((x) => ({
      Type: 'authenticate-oidc', Order: 1,
      AuthenticateOidcConfig: {
        Issuer: 'https://idp.example.com', AuthorizationEndpoint: 'https://idp.example.com/authorize', TokenEndpoint: 'https://idp.example.com/token',
        UserInfoEndpoint: 'https://idp.example.com/userinfo', ClientId: 'c', ClientSecret: 's', ...x,
      },
    })),
    ...[
      'arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_aaaaaaaaa', 'arn:aws:cognito-idp:eu-west-1:123456789012:userpool/eu-west-1_aaaaaaaaa',
      'arn:aws:cognito-idp:us-east-1:123456789012:userpool/bad', 'bad',
    ].map((arn) => ({ Type: 'authenticate-cognito', Order: 1, AuthenticateCognitoConfig: { UserPoolArn: arn, UserPoolClientId: 'c', UserPoolDomain: 'd' } })),
    { Type: 'authenticate-cognito', Order: 1, AuthenticateCognitoConfig: { UserPoolArn: 'arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_aaaaaaaaa', UserPoolClientId: 'c', UserPoolDomain: 'd', SessionTimeout: 604801 } },
    { Type: 'bad' },
  ];
}

/** アクションのリスト全体の組み替え（順序、認証 + 転送、2 つのルーティング）。 */
function actionLists(tgs: string[]): any[][] {
  const tg = tgs[0];
  const oidc = {
    Type: 'authenticate-oidc',
    AuthenticateOidcConfig: {
      Issuer: 'https://idp.example.com', AuthorizationEndpoint: 'https://idp.example.com/authorize', TokenEndpoint: 'https://idp.example.com/token',
      UserInfoEndpoint: 'https://idp.example.com/userinfo', ClientId: 'c', ClientSecret: 's',
    },
  };
  const fixed = { Type: 'fixed-response', FixedResponseConfig: { StatusCode: '200' } };
  const redirect = { Type: 'redirect', RedirectConfig: { StatusCode: 'HTTP_301', Host: 'example.com' } };
  const fwd = tg ? { Type: 'forward', TargetGroupArn: TGARN(tg) } : fixed;
  return [
    [],
    [{ ...oidc, Order: 1 }, { ...fwd, Order: 2 }],
    [oidc, fwd],
    [{ ...oidc, Order: 2 }, { ...fwd, Order: 1 }],
    [{ ...oidc, Order: 1 }, { ...fwd, Order: 1 }],
    [{ ...oidc, Order: 1 }, { ...oidc, Order: 2 }, { ...fwd, Order: 3 }],
    [{ ...fixed, Order: 1 }, { ...redirect, Order: 2 }],
    [{ ...fwd, Order: 1 }, { ...fixed, Order: 2 }],
    [{ ...fwd, Order: 0 }], [{ ...fwd, Order: 1 }], [{ ...fwd, Order: 50000 }], [{ ...fwd, Order: 50001 }],
    [fwd, fwd],
  ];
}

const CONDITIONS: any[][] = [
  [{ Field: 'path-pattern', Values: ['/a'] }],
  [{ Field: 'path-pattern', PathPatternConfig: { Values: ['/a'] } }],
  [{ Field: 'path-pattern', PathPatternConfig: { Values: ['/a', '/b', '/c', '/d', '/e'] } }],
  [{ Field: 'path-pattern', PathPatternConfig: { Values: ['/a', '/b', '/c', '/d', '/e', '/f'] } }],
  [{ Field: 'path-pattern', PathPatternConfig: { Values: [`/${a(127)}`] } }],
  [{ Field: 'path-pattern', PathPatternConfig: { Values: [`/${a(128)}`] } }],
  [{ Field: 'path-pattern', PathPatternConfig: { Values: ['a'] } }],
  [{ Field: 'path-pattern', PathPatternConfig: { Values: ['/a b'] } }],
  [{ Field: 'path-pattern', PathPatternConfig: { Values: [] } }],
  [{ Field: 'path-pattern', PathPatternConfig: { RegexValues: ['^/a$'] } }],
  [{ Field: 'path-pattern', PathPatternConfig: { RegexValues: ['('] } }],
  [{ Field: 'path-pattern', PathPatternConfig: { Values: ['/a'], RegexValues: ['^/a$'] } }],
  [{ Field: 'path-pattern', Values: ['/a'], PathPatternConfig: { Values: ['/a'] } }],
  [{ Field: 'path-pattern', HostHeaderConfig: { Values: ['example.com'] } }],
  [{ Field: 'path-pattern' }],
  [{ Field: 'path-pattern', Values: ['/a'] }, { Field: 'path-pattern', Values: ['/b'] }],
  [{ Field: 'host-header', HostHeaderConfig: { Values: ['example.com'] } }],
  [{ Field: 'host-header', HostHeaderConfig: { Values: ['*.example.com'] } }],
  [{ Field: 'host-header', HostHeaderConfig: { Values: ['example'] } }],
  [{ Field: 'host-header', HostHeaderConfig: { Values: ['exa_mple.com'] } }],
  [{ Field: 'host-header', HostHeaderConfig: { Values: ['EXAMPLE.com'] } }],
  [{ Field: 'host-header', HostHeaderConfig: { Values: ['example.com:8080'] } }],
  [{ Field: 'host-header', HostHeaderConfig: { Values: [`${a(124)}.com`] } }],
  [{ Field: 'host-header', HostHeaderConfig: { Values: [`${a(125)}.com`] } }],
  [{ Field: 'host-header', HostHeaderConfig: { RegexValues: ['^example\\.com$'] } }],
  [{ Field: 'host-header', HostHeaderConfig: { Values: ['a.example.com'] } }, { Field: 'path-pattern', PathPatternConfig: { Values: ['/a', '/b', '/c', '/d'] } }],
  [{ Field: 'host-header', HostHeaderConfig: { Values: ['a.example.com'] } }, { Field: 'path-pattern', PathPatternConfig: { Values: ['/a', '/b', '/c', '/d', '/e'] } }],
  [{ Field: 'http-header', HttpHeaderConfig: { HttpHeaderName: 'X-A', Values: ['v'] } }],
  [{ Field: 'http-header', HttpHeaderConfig: { HttpHeaderName: 'Host', Values: ['v'] } }],
  [{ Field: 'http-header', HttpHeaderConfig: { HttpHeaderName: a(40), Values: ['v'] } }],
  [{ Field: 'http-header', HttpHeaderConfig: { HttpHeaderName: a(41), Values: ['v'] } }],
  [{ Field: 'http-header', HttpHeaderConfig: { HttpHeaderName: 'X A', Values: ['v'] } }],
  [{ Field: 'http-header', HttpHeaderConfig: { HttpHeaderName: '', Values: ['v'] } }],
  [{ Field: 'http-header', HttpHeaderConfig: { Values: ['v'] } }],
  [{ Field: 'http-header', HttpHeaderConfig: { HttpHeaderName: 'X-A', RegexValues: ['^v$'] } }],
  [{ Field: 'http-header', HttpHeaderConfig: { HttpHeaderName: 'X-A', Values: ['v'] } }, { Field: 'http-header', HttpHeaderConfig: { HttpHeaderName: 'X-B', Values: ['v'] } }],
  [{ Field: 'http-request-method', HttpRequestMethodConfig: { Values: ['GET'] } }],
  [{ Field: 'http-request-method', HttpRequestMethodConfig: { Values: ['get'] } }],
  [{ Field: 'http-request-method', HttpRequestMethodConfig: { Values: ['CUSTOM_VERB'] } }],
  [{ Field: 'http-request-method', HttpRequestMethodConfig: { Values: ['GET*'] } }],
  [{ Field: 'http-request-method', HttpRequestMethodConfig: { Values: [a(40).toUpperCase()] } }],
  [{ Field: 'http-request-method', HttpRequestMethodConfig: { Values: [a(41).toUpperCase()] } }],
  [{ Field: 'query-string', QueryStringConfig: { Values: [{ Key: 'a', Value: 'b' }] } }],
  [{ Field: 'query-string', QueryStringConfig: { Values: [{ Value: 'b' }] } }],
  [{ Field: 'query-string', QueryStringConfig: { Values: [{ Key: 'a' }] } }],
  [{ Field: 'query-string', QueryStringConfig: { Values: [{ Key: 'a', Value: '*' }] } }],
  [{ Field: 'query-string', QueryStringConfig: { Values: [{ Key: 'a', Value: a(128) }] } }],
  [{ Field: 'query-string', QueryStringConfig: { Values: [{ Key: 'a', Value: a(129) }] } }],
  [{ Field: 'query-string', QueryStringConfig: { Values: [{ Key: 'a b', Value: 'c' }] } }],
  [{ Field: 'query-string', QueryStringConfig: { Values: [] } }],
  [{ Field: 'source-ip', SourceIpConfig: { Values: ['10.0.0.0/24'] } }],
  [{ Field: 'source-ip', SourceIpConfig: { Values: ['10.0.0.1'] } }],
  [{ Field: 'source-ip', SourceIpConfig: { Values: ['10.0.0.1/24'] } }],
  [{ Field: 'source-ip', SourceIpConfig: { Values: ['10.0.0.0/33'] } }],
  [{ Field: 'source-ip', SourceIpConfig: { Values: ['0.0.0.0/0'] } }],
  [{ Field: 'source-ip', SourceIpConfig: { Values: ['255.255.255.255/32'] } }],
  [{ Field: 'source-ip', SourceIpConfig: { Values: ['2001:db8::/32'] } }],
  [{ Field: 'source-ip', SourceIpConfig: { Values: ['2001:db8::/129'] } }],
  [{ Field: 'source-ip', SourceIpConfig: { Values: ['abc'] } }],
  [{ Field: 'source-ip', SourceIpConfig: { Values: [] } }],
  [{ Field: 'header', Values: ['a'] }],
  [{ Field: 'Path-Pattern', Values: ['/a'] }],
  [{ Field: '', Values: ['/a'] }],
  [{ Values: ['/a'] }],
  [],
];

/** リソースタイプ -> プロパティ -> 置き換える値（値域の代表、境界の両側、形の崩れ）。 */
export const VALUES: Record<string, Record<string, unknown[]>> = {
  [TG]: {
    Protocol: ['HTTP', 'HTTPS', 'TCP', 'TLS', 'UDP', 'TCP_UDP', 'GENEVE', 'QUIC', 'TCP_QUIC', 'http', ''],
    ProtocolVersion: ['HTTP1', 'HTTP2', 'GRPC', 'http2', 'HTTP/2', ''],
    Port: [0, 1, 65535, 65536, 6081, -1],
    TargetType: ['instance', 'ip', 'lambda', 'alb', 'INSTANCE', ''],
    IpAddressType: ['ipv4', 'ipv6', 'IPV6', 'dualstack', ''],
    HealthCheckProtocol: ['HTTP', 'HTTPS', 'TCP', 'TLS', 'UDP', 'GENEVE', 'http', ''],
    HealthCheckPort: ['traffic-port', '1', '65535', '0', '65536', 'abc', ''],
    HealthCheckEnabled: [true, false],
    HealthCheckPath: ['/', '/health', 'health', '', `/${a(1023)}`, `/${a(1024)}`],
    HealthCheckIntervalSeconds: [4, 5, 300, 301],
    HealthCheckTimeoutSeconds: [1, 2, 120, 121],
    HealthyThresholdCount: [1, 2, 10, 11],
    UnhealthyThresholdCount: [1, 2, 10, 11],
    Matcher: [
      { HttpCode: '200' }, { HttpCode: '200-299' }, { HttpCode: '200,302' }, { HttpCode: '199' }, { HttpCode: '499' }, { HttpCode: '500' }, { HttpCode: '599' },
      { HttpCode: '600' }, { HttpCode: '200-199' }, { HttpCode: 'abc' }, { HttpCode: '' }, { GrpcCode: '0' }, { GrpcCode: '0-99' }, { GrpcCode: '99' },
      { GrpcCode: '100' }, { GrpcCode: '12' }, { HttpCode: '200', GrpcCode: '0' }, {},
    ],
    Name: ['tg', a(32), a(33), '-tg', 'tg-', 'internal-tg', 'tg_1', 'tg.1', ''],
    TargetControlPort: [0, 1, 65535, 65536],
    Targets: [[], [{ Id: '10.0.1.5' }], [{ Id: '10.0.1.5', AvailabilityZone: 'all' }], [{ Id: '8.8.8.8', AvailabilityZone: 'all' }], [{ Id: '172.31.0.10' }],
      [{ Id: '10.0.1.5', Port: 0 }], [{ Id: '10.0.1.5', Port: 65536 }], [{ Id: 'i-0123456789abcdef0' }]],
  },
  [LB]: {
    Type: ['application', 'network', 'gateway', 'APPLICATION', ''],
    Scheme: ['internet-facing', 'internal', 'INTERNAL', ''],
    IpAddressType: ['ipv4', 'dualstack', 'dualstack-without-public-ipv4', 'ipv6', 'DUALSTACK', ''],
    Name: ['lb', a(32), a(33), '-lb', 'lb-', 'internal-lb', 'lb_1', 'lb.1', ''],
    Subnets: [[], [BENCH_SUBNETS[0]], [BENCH_SUBNETS[0], BENCH_SUBNETS[1]], [BENCH_SUBNETS[0], BENCH_SUBNETS[0]], BENCH_SUBNETS, ['subnet-0123456789abcdef0']],
    SecurityGroups: [[], [BENCH_SG], [BENCH_SG, BENCH_SG], ['sg-0123456789abcdef0']],
    SubnetMappings: [
      [{ SubnetId: BENCH_SUBNETS[0] }, { SubnetId: BENCH_SUBNETS[1] }],
      [{ SubnetId: BENCH_SUBNETS[0], PrivateIPv4Address: '172.31.0.10' }],
      [{ SubnetId: BENCH_SUBNETS[0], PrivateIPv4Address: '10.9.9.9' }],
      [{ SubnetId: BENCH_SUBNETS[0], IPv6Address: '2600:1f13:1::1' }],
      [{ SubnetId: BENCH_SUBNETS[0], AllocationId: 'eipalloc-0123456789abcdef0' }],
      [{ SubnetId: BENCH_SUBNETS[0], SourceNatIpv6Prefix: 'auto_assigned' }],
    ],
    EnablePrefixForIpv6SourceNat: ['on', 'off', 'ON', ''],
    EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic: ['on', 'off', 'ON', ''],
  },
  [LISTENER]: {
    Protocol: ['HTTP', 'HTTPS', 'TCP', 'TLS', 'UDP', 'TCP_UDP', 'GENEVE', 'QUIC', 'TCP_QUIC', 'http', ''],
    Port: [0, 1, 65535, 65536],
    SslPolicy: ['ELBSecurityPolicy-2016-08', 'ELBSecurityPolicy-TLS13-1-2-2021-06', 'ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04', 'ELBSecurityPolicy-TLS-1-3-2024', 'bad', ''],
    AlpnPolicy: [[], ['HTTP1Only'], ['HTTP2Only'], ['HTTP2Optional'], ['HTTP2Preferred'], ['None'], ['HTTP3'], ['HTTP1Only', 'HTTP2Only']],
    Certificates: [[], [{ CertificateArn: '{{resolve:ssm:/cdkpf/fixtures/acm/wildcard-appnao-com}}' }],
      [{ CertificateArn: '{{resolve:ssm:/cdkpf/fixtures/acm/wildcard-appnao-com}}' }, { CertificateArn: '{{resolve:ssm:/cdkpf/fixtures/acm/wildcard-appnao-com}}' }],
      [{ CertificateArn: 'arn:aws:s3:::my-cert' }], [{}]],
    MutualAuthentication: [{ Mode: 'off' }, { Mode: 'passthrough' }, { Mode: 'verify' }, { Mode: 'required' }, { Mode: 'off', IgnoreClientCertificateExpiry: true },
      { Mode: 'passthrough', AdvertiseTrustStoreCaNames: 'on' }, { Mode: 'off', AdvertiseTrustStoreCaNames: 'off' }, {}],
  },
  [RULE]: {
    Priority: [0, 1, 50000, 50001, -1],
    Conditions: CONDITIONS,
    Transforms: [[], [{ Type: 'host-header-rewrite', HostHeaderRewriteConfig: { Rewrites: [{ Regex: '^(.*)$', Replace: 'x.example.com' }] } }],
      [{ Type: 'url-rewrite', UrlRewriteConfig: { Rewrites: [{ Regex: '^/a/(.*)$', Replace: '/$1' }] } }], [{ Type: 'bad' }]],
  },
  [LCERT]: {
    Certificates: [[], [{ CertificateArn: '{{resolve:ssm:/cdkpf/fixtures/acm/cdkpf-appnao-com}}' }], [{ CertificateArn: 'arn:aws:s3:::my-cert' }]],
  },
};

/** 外すと参照が崩れるだけのプロパティ（外す変異を作らない）。 */
const KEEP = new Set(['LoadBalancerArn', 'ListenerArn']);

/** ルール ID から、変異を細かく当てるリソースタイプ。ほかのタイプは省略と種類の入れ替えだけ。 */
export function primaryType(ruleId: string): string {
  const s = ruleId.replace(/^pf-elbv2-/, '');
  if (/^(tg|tcp-|stickiness|app-cookie|hc-|lambda-)/.test(s)) return TG;
  if (/^(lb-|alb-)/.test(s)) return LB;
  if (/^rule-/.test(s)) return RULE;
  return LISTENER;
}

function* gResource(template: any, id: string, full: boolean): Iterable<Mutant> {
  const r = template.Resources[id];
  const props: Props = r.Properties ?? {};
  const kind = (k: string) => `${r.Type.slice(V2.length)}.${k}`;
  for (const k of Object.keys(props)) {
    if (KEEP.has(k)) continue;
    const c = clone(props); delete c[k]; yield [`omission-${kind(k)}`, withProps(template, id, c)];
  }
  if (!full) {
    for (const k of ['Type', 'Protocol']) for (const v of VALUES[r.Type]?.[k] ?? []) yield [`value-${kind(k)}`, withProps(template, id, { ...props, [k]: clone(v) })];
    return;
  }
  for (const [k, vals] of Object.entries(VALUES[r.Type] ?? {})) {
    for (const v of vals) yield [`value-${kind(k)}`, withProps(template, id, { ...props, [k]: clone(v) })];
  }
  for (const [k, v] of Object.entries(props)) {
    if (!isObj(v) || KEEP.has(k)) continue;
    for (const f of Object.keys(v)) { const c = clone(props); delete c[k][f]; yield [`omission-${kind(`${k}.${f}`)}`, withProps(template, id, c)]; }
  }
  yield* gAttributes(template, id);
  const tgs = idsOf(template, TG);
  const actKey = r.Type === LISTENER ? 'DefaultActions' : r.Type === RULE ? 'Actions' : undefined;
  if (actKey) {
    const acts: any[] = Array.isArray(props[actKey]) ? props[actKey] : [];
    for (let i = 0; i < Math.max(acts.length, 1); i++) {
      for (const v of actionVariants(tgs)) {
        const l = clone(acts); const order = l[i]?.Order;
        l[i] = order === undefined || v.Order !== undefined ? clone(v) : { ...clone(v), Order: order };
        yield [`action-${kind(actKey)}`, withProps(template, id, { ...props, [actKey]: l })];
      }
    }
    for (const l of actionLists(tgs)) yield [`actions-${kind(actKey)}`, withProps(template, id, { ...props, [actKey]: l })];
  }
}

/** 種類の入れ替え: LoadBalancer の Type と、それに合わせたリスナー / ターゲットグループのプロトコル。 */
function* gKindSwap(template: any): Iterable<Mutant> {
  const lb = idsOf(template, LB)[0];
  if (!lb) return;
  const pairs: [string, string][] = [['application', 'HTTP'], ['network', 'TCP'], ['network', 'TLS'], ['network', 'UDP'], ['gateway', 'GENEVE']];
  for (const [type, proto] of pairs) {
    const t = clone(template);
    t.Resources[lb].Properties.Type = type;
    if (type === 'gateway') { delete t.Resources[lb].Properties.SecurityGroups; delete t.Resources[lb].Properties.Scheme; }
    for (const l of idsOf(t, LISTENER)) {
      const p = t.Resources[l].Properties;
      if (type === 'gateway') { delete p.Protocol; delete p.Port; } else { p.Protocol = proto; }
      if (proto !== 'HTTPS' && proto !== 'TLS') { delete p.Certificates; delete p.SslPolicy; }
    }
    for (const g of idsOf(t, TG)) {
      const p = t.Resources[g].Properties;
      p.Protocol = proto;
      if (proto === 'GENEVE') p.Port = 6081;
      delete p.HealthCheckProtocol;
    }
    yield ['kind-swap', t];
  }
}

/** リソースを足す変異（2 つ目のルール、2 つ目のリスナー、2 つ目の LB、ターゲットグループ）。 */
function* gAdded(template: any): Iterable<Mutant> {
  const add = (kind: string, extra: Record<string, any>): Mutant => {
    const t = clone(template);
    Object.assign(t.Resources, clone(extra));
    return [kind, t];
  };
  for (const id of idsOf(template, RULE)) yield add('added-rule', { [`${id}Copy`]: clone(template.Resources[id]) });
  for (const id of idsOf(template, RULE)) {
    const r = clone(template.Resources[id]);
    r.Properties.Priority = Number(r.Properties.Priority ?? 0) + 1;
    yield add('added-rule', { [`${id}Next`]: r });
  }
  for (const id of idsOf(template, LISTENER)) {
    const l = clone(template.Resources[id]);
    yield add('added-listener', { [`${id}Copy`]: l });
    l.Properties.Port = Number(l.Properties.Port ?? 80) + 1;
    yield add('added-listener', { [`${id}Next`]: l });
  }
  const lb = idsOf(template, LB)[0];
  const tg = idsOf(template, TG)[0];
  if (lb && tg && idsOf(template, LISTENER).length) {
    const lb2 = clone(template.Resources[lb]);
    delete lb2.Properties.Name;
    const l = clone(template.Resources[idsOf(template, LISTENER)[0]]);
    l.Properties.LoadBalancerArn = { Ref: 'AddLb' };
    yield add('added-load-balancer', { AddLb: lb2, AddListener: l });
  }
  for (const id of idsOf(template, TG)) {
    const g = clone(template.Resources[id]);
    delete g.Properties.Name;
    yield add('added-target-group', { [`${id}Copy`]: g });
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-elbv2-';

export const elbv2: ApiFamily = {
  name: 'elbv2',
  resourceTypes: TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  translationLoss: {},
  notApplicable: {
    [`${P}listener-cert-region`]: 'the fail template is a probe custom resource that calls CreateListener in another Region with a certificate from this one; '
      + 'the certificate in the other Region is account state the emulator does not have',
    [`${P}listener-certificate-region`]: 'the fail template is a probe custom resource that calls AddListenerCertificates with a certificate from another Region',
    [`${P}listener-mtls-truststore-region`]: 'the fail template is a probe custom resource that calls CreateListener with a trust store from another Region',
  },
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
    yield* gKindSwap(pass);
    yield* gAdded(pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const res: Resources = template.Resources ?? {};
    for (const [id, r] of Object.entries<any>(res)) {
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
        if (!isObj(v)) continue;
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
