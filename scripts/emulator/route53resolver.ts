/**
 * emulator-sweep の Route 53 Resolver ファミリー（AWS::Route53Resolver::*）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの前提リソース（VPC、`AWS::EC2::VPCCidrBlock`、サブネット、
 * セキュリティグループ、ロググループ）をエミュレータに作り（エミュレータの Resolver はサブネット・VPC・ロググループを引く:
 * 存在しないサブネットは `The subnet ID ... does not exist`、存在しない VPC の DNSSEC は AccessDenied、存在しないロググループへの
 * クエリログ設定も AccessDenied、2026-12-13 に実測）、続けて Resolver のリソースを参照される側から順に API で作る:
 *   FirewallDomainList                    -> CreateFirewallDomainList（+ Domains を UpdateFirewallDomains ADD、
 *                                            DomainFileUrl を ImportFirewallDomains REPLACE）、GetFirewallDomainList / ListFirewallDomains
 *   FirewallRuleGroup                     -> CreateFirewallRuleGroup + FirewallRules 1 つごとに CreateFirewallRule、
 *                                            GetFirewallRuleGroup / ListFirewallRules
 *   FirewallRuleGroupAssociation          -> AssociateFirewallRuleGroup（COMPLETE まで待つ）、GetFirewallRuleGroupAssociation
 *   ResolverQueryLoggingConfig            -> CreateResolverQueryLogConfig、GetResolverQueryLogConfig
 *   ResolverQueryLoggingConfigAssociation -> AssociateResolverQueryLogConfig（ACTIVE まで待つ）、GetResolverQueryLogConfigAssociation
 *   ResolverDNSSECConfig                  -> UpdateResolverDnssecConfig ENABLE（ENABLED まで待つ）、GetResolverDnssecConfig
 *   OutpostResolver                       -> CreateOutpostResolver（OPERATIONAL まで待つ）、GetOutpostResolver
 *   ResolverEndpoint                      -> CreateResolverEndpoint（OPERATIONAL まで待つ）、GetResolverEndpoint /
 *                                            ListResolverEndpointIpAddresses
 *   ResolverRule                          -> CreateResolverRule、GetResolverRule
 *   ResolverRuleAssociation               -> AssociateResolverRule（COMPLETE まで待つ）、GetResolverRuleAssociation
 * 待ちの末に止まった状態が成功の状態でなければ（FAILED、ACTION_NEEDED など）拒否とみなす。後片付けは逆順で、
 * 関連付けの解除とエンドポイントの削除は消えるまで待つ（待たないと次の変異体が「同じ VPC に関連付け済み」で落ちる）。
 * 呼び出しの前にエミュレータに残っている Resolver のリソース（前の呼び出しの取りこぼし）を全部消す。
 * このファミリーはエミュレータを専有する前提（並べて sweep しない）。
 *
 * プロパティの名前と形は CloudFormation と API で同じ（PascalCase）。CloudFormation のレジストリスキーマ
 * （aws-route53resolver-*.json）と SDK のモデル（client-route53resolver 3.1189.0）を 2026-12-13 に突き合わせた。違うのは、
 * FirewallRuleGroup の FirewallRules（API では別の CreateFirewallRule）、FirewallDomainList の Domains / DomainFileUrl
 * （別の呼び出し）、DNSSEC 設定（UpdateResolverDnssecConfig の ResourceId だけ）、TargetIps の Port（CloudFormation では文字列）
 * だけ。それで SDK のスキーマに沿って歩き、スキーマに無い項目と読み取り専用の項目は MapperError にする（黙って捨てない）。
 * API で必須の Name（ファイアウォールのルール、関連付け、クエリログ設定）は CloudFormation のハンドラーが生成するので
 * 書かれていなければ生成し、CreatorRequestId は呼び出しごとの乱数にする。
 * 参照: Ref / Fn::GetAtt（作ったリソースの ID / ARN はトークンにして呼び出し時に置き換える）/ Fn::Sub / Fn::Join /
 * Fn::Select / Fn::Split / Fn::GetAZs と、IPv6 サブネットの `Fn::Cidr`（VPC の `Ipv6CidrBlocks` を /64 に切るものだけ）。
 * `AWS::StackId` は呼び出しごとの乱数の UUID を持つ ARN（bench のテンプレートは名前をそこから作る）。
 * 変異は Resolver のリソースに 1 つずつ掛ける（EC2 とロググループは変えない）。
 */
import { randomBytes, randomUUID } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as logsSdk from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as ec2 from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as r53r from '@aws-sdk/client-route53resolver';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::Route53Resolver::';
const VPC = 'AWS::EC2::VPC';
const VPC_CIDR = 'AWS::EC2::VPCCidrBlock';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const LG = 'AWS::Logs::LogGroup';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];

export type Kind = 'fdl' | 'frg' | 'frga' | 'qlc' | 'qlca' | 'dnssec' | 'outpost' | 'endpoint' | 'rule' | 'ruleassoc';
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}FirewallDomainList`]: 'fdl',
  [`${NS}FirewallRuleGroup`]: 'frg',
  [`${NS}FirewallRuleGroupAssociation`]: 'frga',
  [`${NS}ResolverQueryLoggingConfig`]: 'qlc',
  [`${NS}ResolverQueryLoggingConfigAssociation`]: 'qlca',
  [`${NS}ResolverDNSSECConfig`]: 'dnssec',
  [`${NS}OutpostResolver`]: 'outpost',
  [`${NS}ResolverEndpoint`]: 'endpoint',
  [`${NS}ResolverRule`]: 'rule',
  [`${NS}ResolverRuleAssociation`]: 'ruleassoc',
};
/** 作る順（参照される側が先）。同じタイプの中は論理 ID 順。 */
export const ORDER: readonly string[] = [VPC, VPC_CIDR, SUBNET, SG, LG, ...Object.keys(KIND_OF)];
const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- tokens

/** 呼び出しのときにしか決まらない値はトークンにしておく（API 入力は決定的、call が置き換える）。 */
export const TOKEN = {
  ref: (id: string) => `\${cdkpf:ref:${id}}`,
  att: (id: string, attr: string) => `\${cdkpf:att:${id}.${attr}}`,
  /** VPC の IPv6 ブロック（/56）を /bits に切った index 番目。 */
  cidr6: (vpcId: string, index: number, bits: number) => `\${cdkpf:cidr6:${vpcId}.${index}.${bits}}`,
  /** CloudFormation が生成する名前（呼び出しごとの乱数に替える）。 */
  name: (id: string) => `cdkpf-${id}-NAME`,
};
/** AWS::StackId の UUID（呼び出しごとの乱数）。 */
export const STACK_TOKEN = '${cdkpf:stack}';
const TOKEN_RE = /\$\{cdkpf:(ref|att|cidr6):([^}]+)\}/g;

/** Ref / GetAtt で返せるもの。Ref は REF_ATTR の属性と同じ値。 */
const ATTRS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['VpcId', 'CidrBlock', 'DefaultSecurityGroup', 'Ipv6CidrBlock'],
  [VPC_CIDR]: [],
  [SUBNET]: ['SubnetId', 'VpcId', 'AvailabilityZone', 'CidrBlock'],
  [SG]: ['GroupId', 'VpcId'],
  [LG]: ['Arn'],
  fdl: ['Id', 'Arn'],
  frg: ['Id', 'Arn'],
  frga: ['Id', 'Arn'],
  qlc: ['Id', 'Arn'],
  qlca: ['Id'],
  dnssec: ['Id'],
  outpost: ['Id', 'Arn'],
  endpoint: ['ResolverEndpointId', 'Arn', 'HostVPCId'],
  rule: ['ResolverRuleId', 'Arn'],
  ruleassoc: ['ResolverRuleAssociationId'],
};
const attrsOf = (t: string): readonly string[] | undefined => ATTRS[KIND_OF[t] ?? t];

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
  'AWS::StackId': `arn:aws:cloudformation:${REGION}:${EMULATOR_ACCOUNT}:stack/cdkpf/${STACK_TOKEN}`,
};

type Resources = Record<string, any>;

/** 他のファミリー（Route 53 Profiles）が自分のリソースタイプを参照できるようにするための、タイプ -> GetAtt できる属性。 */
export type ExtraAttrs = Readonly<Record<string, readonly string[]>>;

function refValue(id: string, res: Resources, where: string, extra: ExtraAttrs = {}): string {
  const t = res[id]?.Type;
  if (t !== undefined && (ORDER.includes(t) || extra[t] !== undefined)) return TOKEN.ref(id);
  throw new MapperError(`${where}: Ref to ${JSON.stringify(id)} cannot be resolved`);
}

function attValue(id: string, attr: string, res: Resources, where: string, extra: ExtraAttrs = {}): unknown {
  const t = res[id]?.Type;
  if (t !== undefined && extra[t]?.includes(attr)) return TOKEN.att(id, attr);
  // VPC の Ipv6CidrBlocks はリスト（Amazon 提供の /56 を 1 つだけ扱う）
  if (t === VPC && attr === 'Ipv6CidrBlocks') return [TOKEN.att(id, 'Ipv6CidrBlock')];
  if (t !== undefined && attrsOf(t)?.includes(attr)) return TOKEN.att(id, attr);
  throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} cannot be resolved`);
}

const ATT_IPV6_RE = /^\$\{cdkpf:att:([^.}]+)\.Ipv6CidrBlock\}$/;

/** 値の中の組み込み関数を解決する（擬似パラメータと、作るリソースのトークン）。 */
export function resolveValue(v: unknown, res: Resources, where: string, extra: ExtraAttrs = {}): unknown {
  if (typeof v === 'string') {
    if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
    return v;
  }
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, res, `${where}[${i}]`, extra));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const one = keys.length === 1 ? keys[0] : undefined;
  if (one === 'Ref') {
    if (typeof v.Ref !== 'string') throw new MapperError(`${where}: malformed Ref`);
    if (PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    return refValue(v.Ref, res, where, extra);
  }
  if (one === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    if (typeof id !== 'string' || typeof attr !== 'string') throw new MapperError(`${where}: malformed Fn::GetAtt`);
    return attValue(id, attr, res, where, extra);
  }
  if (one === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return resolveValue(v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      const x = attr === undefined ? refValue(id, res, where, extra) : attValue(id, attr, res, where, extra);
      if (typeof x !== 'string') throw new MapperError(`${where}: Fn::Sub variable \${${name}} is not a string`);
      return x;
    }), res, where, extra);
  }
  if (one === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], res, `${where}.Fn::Join`, extra);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (one === 'Fn::Split') {
    const s = v['Fn::Split'];
    if (!Array.isArray(s) || s.length !== 2 || typeof s[0] !== 'string' || s[0] === '') throw new MapperError(`${where}: malformed Fn::Split`);
    const text = resolveValue(s[1], res, `${where}.Fn::Split`, extra);
    if (typeof text !== 'string') throw new MapperError(`${where}: Fn::Split of a non-string`);
    return text.split(s[0]);
  }
  if (one === 'Fn::Select') {
    const s = v['Fn::Select'];
    if (!Array.isArray(s) || s.length !== 2) throw new MapperError(`${where}: malformed Fn::Select`);
    const i = Number(resolveValue(s[0], res, `${where}.Fn::Select[0]`, extra));
    const list = resolveValue(s[1], res, `${where}.Fn::Select[1]`, extra);
    if (!Array.isArray(list) || !Number.isInteger(i) || i < 0 || i >= list.length) throw new MapperError(`${where}: Fn::Select out of range`);
    return list[i];
  }
  if (one === 'Fn::GetAZs') {
    const r = v['Fn::GetAZs'];
    if (r === '' || r === REGION || (isObj(r) && r.Ref === 'AWS::Region')) return [...AZS];
    throw new MapperError(`${where}: Fn::GetAZs of another Region`);
  }
  if (one === 'Fn::Cidr') {
    const c = v['Fn::Cidr'];
    if (!Array.isArray(c) || c.length !== 3) throw new MapperError(`${where}: malformed Fn::Cidr`);
    const block = resolveValue(c[0], res, `${where}.Fn::Cidr[0]`, extra);
    const count = Number(c[1]);
    const hostBits = Number(c[2]);
    const m = typeof block === 'string' ? ATT_IPV6_RE.exec(block) : null;
    if (!m || !Number.isInteger(count) || count < 1 || count > 256 || hostBits !== 64) {
      throw new MapperError(`${where}: only Fn::Cidr of a VPC's Ipv6CidrBlocks into /64 is supported`);
    }
    return Array.from({ length: count }, (_x, i) => TOKEN.cidr6(m[1], i, 128 - hostBits));
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], res, `${where}.${k}`, extra);
  return out;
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

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'number') return x[0];
  return x;
};

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

/**
 * CloudFormation の値を SDK スキーマの型に写す（名前は同じ）。`skip` の項目（API だけにある CreatorRequestId など）と
 * スキーマに無い項目は MapperError。
 */
export function toShape(v: unknown, schema: any, where: string, skip: readonly string[] = []): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s === 0) return str(v, where);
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
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const i = skip.includes(k) ? -1 : names.indexOf(k);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[k] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA = (n: string) => (r53r as any)[`${n}$`];

/** リソース 1 つの呼び出し。 */
export interface Step {
  readonly id: string;
  readonly type: string;
  /** 作成の呼び出しの入力（Resolver: Create* / Associate* / UpdateResolverDnssecConfig の入力。EC2 / Logs も同じ）。 */
  readonly input: Record<string, any>;
  /** FirewallDomainList: UpdateFirewallDomains ADD の Domains。 */
  readonly domains?: string[];
  /** FirewallDomainList: ImportFirewallDomains REPLACE の DomainFileUrl。 */
  readonly domainFileUrl?: string;
  /** FirewallRuleGroup: CreateFirewallRule 1 つずつの入力（FirewallRuleGroupId は呼び出しで足す）。 */
  readonly rules?: Record<string, any>[];
}

export function mapResolver(type: string, id: string, p: Record<string, any>): Step {
  const kind = KIND_OF[type];
  const w = `${id}.Properties`;
  switch (kind) {
    case 'fdl': {
      only(p, ['Name', 'Domains', 'DomainFileUrl', 'Tags'], w);
      const { Domains, DomainFileUrl, ...rest } = p;
      const input = toShape(rest, SCHEMA('CreateFirewallDomainListRequest'), w) as Record<string, any>;
      if (input.Name === undefined) input.Name = TOKEN.name(id);
      const out: { -readonly [K in keyof Step]: Step[K] } = { id, type, input };
      if (Domains !== undefined) {
        if (!Array.isArray(Domains)) throw new MapperError(`${w}.Domains: not a list`);
        // 空のリストは CloudFormation が送らない（何も足さない）として扱う
        if (Domains.length) out.domains = Domains.map((d: unknown, i: number) => str(d, `${w}.Domains[${i}]`));
      }
      if (DomainFileUrl !== undefined) out.domainFileUrl = str(DomainFileUrl, `${w}.DomainFileUrl`);
      return out;
    }
    case 'frg': {
      only(p, ['Name', 'FirewallRules', 'Tags'], w);
      const { FirewallRules, ...rest } = p;
      const input = toShape(rest, SCHEMA('CreateFirewallRuleGroupRequest'), w) as Record<string, any>;
      if (input.Name === undefined) input.Name = TOKEN.name(id);
      let rules: Record<string, any>[] | undefined;
      if (FirewallRules !== undefined) {
        if (!Array.isArray(FirewallRules)) throw new MapperError(`${w}.FirewallRules: not a list`);
        rules = FirewallRules.map((r: unknown, i: number) => {
          const rw = `${w}.FirewallRules[${i}]`;
          // FirewallRuleGroupId / Name / CreatorRequestId は API だけの項目（呼び出しで足す）。
          // FirewallThreatProtectionId / Status は CloudFormation の読み取り専用
          const x = toShape(r, SCHEMA('CreateFirewallRuleRequest'), rw, ['FirewallRuleGroupId', 'Name', 'CreatorRequestId']) as Record<string, any>;
          x.Name = `${TOKEN.name(id)}-${i}`;
          return x;
        });
      }
      return { id, type, input, ...(rules ? { rules } : {}) };
    }
    case 'frga': {
      const input = toShape(p, SCHEMA('AssociateFirewallRuleGroupRequest'), w, ['CreatorRequestId']) as Record<string, any>;
      if (input.Name === undefined) input.Name = TOKEN.name(id);
      return { id, type, input };
    }
    case 'qlc': {
      const input = toShape(p, SCHEMA('CreateResolverQueryLogConfigRequest'), w, ['CreatorRequestId']) as Record<string, any>;
      if (input.Name === undefined) input.Name = TOKEN.name(id);
      return { id, type, input };
    }
    case 'qlca':
      return { id, type, input: toShape(p, SCHEMA('AssociateResolverQueryLogConfigRequest'), w) as Record<string, any> };
    case 'dnssec': {
      // Validation は API だけの項目（CloudFormation のリソースがあること自体が ENABLE）
      const input = toShape(p, SCHEMA('UpdateResolverDnssecConfigRequest'), w, ['Validation']) as Record<string, any>;
      return { id, type, input: { ...input, Validation: 'ENABLE' } };
    }
    case 'outpost':
      return { id, type, input: toShape(p, SCHEMA('CreateOutpostResolverRequest'), w, ['CreatorRequestId']) as Record<string, any> };
    case 'endpoint':
      return { id, type, input: toShape(p, SCHEMA('CreateResolverEndpointRequest'), w, ['CreatorRequestId']) as Record<string, any> };
    case 'rule':
      return { id, type, input: toShape(p, SCHEMA('CreateResolverRuleRequest'), w, ['CreatorRequestId']) as Record<string, any> };
    case 'ruleassoc':
      return { id, type, input: toShape(p, SCHEMA('AssociateResolverRuleRequest'), w) as Record<string, any> };
    default:
      throw new MapperError(`${id}: resource type ${type} is not mapped`);
  }
}

function set(o: Record<string, any>, k: string, v: unknown, f: (x: unknown, w: string) => unknown, where: string): void {
  if (v !== undefined) o[k] = f(v, `${where}.${k}`);
}
const bool = (v: unknown, where: string): boolean => {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
};

export function mapPrereq(id: string, type: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  const o: Record<string, any> = {};
  switch (type) {
    case VPC:
      only(p, ['CidrBlock', 'EnableDnsHostnames', 'EnableDnsSupport'], w);
      set(o, 'CidrBlock', p.CidrBlock, str, w);
      return o;
    case VPC_CIDR:
      only(p, ['VpcId', 'AmazonProvidedIpv6CidrBlock', 'CidrBlock'], w);
      set(o, 'VpcId', p.VpcId, str, w);
      set(o, 'AmazonProvidedIpv6CidrBlock', p.AmazonProvidedIpv6CidrBlock, bool, w);
      set(o, 'CidrBlock', p.CidrBlock, str, w);
      return o;
    case SUBNET:
      only(p, ['VpcId', 'CidrBlock', 'AvailabilityZone', 'Ipv6CidrBlock', 'Ipv6Native'], w);
      for (const k of ['VpcId', 'CidrBlock', 'AvailabilityZone', 'Ipv6CidrBlock']) set(o, k, p[k], str, w);
      set(o, 'Ipv6Native', p.Ipv6Native, bool, w);
      return o;
    case SG:
      only(p, ['GroupDescription', 'GroupName', 'VpcId'], w);
      o.Description = str(p.GroupDescription, `${w}.GroupDescription`);
      o.GroupName = p.GroupName === undefined ? TOKEN.name(id) : str(p.GroupName, `${w}.GroupName`);
      set(o, 'VpcId', p.VpcId, str, w);
      return o;
    default:
      only(p, ['LogGroupName', 'RetentionInDays'], w);
      o.logGroupName = p.LogGroupName === undefined ? `/cdkpf/${TOKEN.name(id)}` : str(p.LogGroupName, `${w}.LogGroupName`);
      return o;
  }
}

export interface ResolverApiInput { readonly steps: Step[] }

export function toApiInput(template: any): ResolverApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'], 'template');
  const res: Resources = template.Resources;
  const steps: Step[] = [];
  for (const id of Object.keys(res).sort()) {
    const r = res[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, TOP_FIELDS, id);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const type = String(r.Type);
    if (!ORDER.includes(type)) throw new MapperError(`${id}: resource type ${type} is not mapped`);
    const raw = r.Properties === undefined ? {} : r.Properties;
    if (!isObj(raw)) throw new MapperError(`${id}.Properties: not an object`);
    const p = resolveValue(raw, res, `${id}.Properties`) as Record<string, any>;
    steps.push(KIND_OF[type] ? mapResolver(type, id, p) : { id, type, input: mapPrereq(id, type, p) });
  }
  if (!steps.some((s) => KIND_OF[s.type])) throw new MapperError('no AWS::Route53Resolver resource');
  steps.sort((a, b) => ORDER.indexOf(a.type) - ORDER.indexOf(b.type) || a.id.localeCompare(b.id));
  return { steps };
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, values: Record<string, string>, names: Record<string, string>, stack: string): T {
  const s = JSON.stringify(v).split(STACK_TOKEN).join(stack).replace(TOKEN_RE, (m, kind: string, body: string) => {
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
  // 名前のトークンは文字列の一部にもなる（`<name>-0` やロググループの `/cdkpf/<name>`）
  return JSON.parse(Object.entries(names).reduce((acc, [k, x]) => acc.split(k).join(x), s));
}

// ---------------------------------------------------------------- emulator call

export interface Clients { readonly r: r53r.Route53ResolverClient; readonly ec2: ec2.EC2Client; readonly logs: logsSdk.CloudWatchLogsClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
export function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    const host = new URL(conn.endpoint).hostname;
    c = { r: new r53r.Route53ResolverClient(cfg), ec2: new ec2.EC2Client(cfg), logs: new logsSdk.CloudWatchLogsClient(cfg) };
    localOnly(c.r, host);
    localOnly(c.ec2, host);
    localOnly(c.logs, host);
    clientCache.set(conn, c);
  }
  return c;
}

const notFound = (e: any) => /NotFound|does not exist/i.test(`${serviceError(e)?.code ?? ''} ${serviceError(e)?.message ?? ''}`);

/** 遷移中の状態でなくなるまで待つ。 */
export async function settle(get: () => Promise<string | undefined>): Promise<string | undefined> {
  let s: string | undefined;
  for (let i = 0; i < 300; i++) {
    s = await get();
    if (s === undefined || !/^(CREATING|UPDATING|DELETING|ASSOCIATING|DISASSOCIATING|ENABLING|DISABLING|IMPORTING|AUTO_RECOVERING)$/.test(s)) return s;
    await sleep(200);
  }
  return s;
}

/** 消えるまで待つ（Get が NotFound を返すか、状態が遷移中でなくなるまで）。 */
export async function gone(get: () => Promise<string | undefined>): Promise<void> {
  try {
    await settle(get);
  } catch (e) {
    if (!notFound(e)) throw e;
  }
}

export async function createPrereq(cs: Clients, s: Step, sent: Record<string, any>, values: Record<string, string>, cleanup: (() => Promise<unknown>)[]): Promise<void> {
  const c = cs.ec2;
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
    case VPC_CIDR: {
      const a = await c.send(new ec2.AssociateVpcCidrBlockCommand(sent as any));
      const assoc = a.Ipv6CidrBlockAssociation ?? a.CidrBlockAssociation;
      cleanup.push(() => c.send(new ec2.DisassociateVpcCidrBlockCommand({ AssociationId: assoc?.AssociationId })));
      const vpcRef = Object.entries(values).find(([k, v]) => v === sent.VpcId && k.startsWith('${cdkpf:ref:'));
      if (vpcRef && a.Ipv6CidrBlockAssociation?.Ipv6CidrBlock) {
        values[TOKEN.att(vpcRef[0].slice('${cdkpf:ref:'.length, -1), 'Ipv6CidrBlock')] = a.Ipv6CidrBlockAssociation.Ipv6CidrBlock;
      }
      put({}, assoc?.AssociationId ?? `cdkpf-${s.id}`);
      return;
    }
    case SUBNET: {
      const sn = (await c.send(new ec2.CreateSubnetCommand(sent as any))).Subnet!;
      cleanup.push(() => c.send(new ec2.DeleteSubnetCommand({ SubnetId: sn.SubnetId })));
      put({ SubnetId: sn.SubnetId, VpcId: sn.VpcId, AvailabilityZone: sn.AvailabilityZone, CidrBlock: sn.CidrBlock }, sn.SubnetId!);
      return;
    }
    case SG: {
      const g = await c.send(new ec2.CreateSecurityGroupCommand(sent as any));
      cleanup.push(() => c.send(new ec2.DeleteSecurityGroupCommand({ GroupId: g.GroupId })));
      put({ GroupId: g.GroupId, VpcId: sent.VpcId }, g.GroupId!);
      return;
    }
    default: {
      await cs.logs.send(new logsSdk.CreateLogGroupCommand({ logGroupName: sent.logGroupName }));
      cleanup.push(() => cs.logs.send(new logsSdk.DeleteLogGroupCommand({ logGroupName: sent.logGroupName })));
      put({ Arn: `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:${sent.logGroupName}:*` }, sent.logGroupName);
    }
  }
}

const rid = () => `cdkpf-${randomBytes(8).toString('hex')}`;

/** 作ったものの読み戻しと片付けに使う鍵。 */
export interface Created { readonly step: Step; readonly sent: Step; readonly key: string }

const OK: Readonly<Record<Kind, string | undefined>> = {
  fdl: 'COMPLETE',
  frg: 'COMPLETE',
  frga: 'COMPLETE',
  qlc: 'CREATED',
  qlca: 'ACTIVE',
  dnssec: 'ENABLED',
  outpost: 'OPERATIONAL',
  endpoint: 'OPERATIONAL',
  rule: 'COMPLETE',
  ruleassoc: 'COMPLETE',
};

/** 作って ID / ARN を values に入れ、片付けを積む。成功の状態でなければ拒否の理由を返す。 */
export async function createResolver(c: r53r.Route53ResolverClient, kind: Kind, s: Step, sent: Step, values: Record<string, string>,
  cleanup: (() => Promise<unknown>)[]): Promise<{ key: string; bad?: string }> {
  const put = (attrs: Record<string, string | undefined>, ref: string) => {
    values[TOKEN.ref(s.id)] = ref;
    for (const [k, v] of Object.entries(attrs)) if (v !== undefined) values[TOKEN.att(s.id, k)] = v;
  };
  const input: any = sent.input;
  const status = async (get: () => Promise<{ Status?: string; StatusMessage?: string } | undefined>) => {
    let msg = '';
    const st = await settle(async () => { const x = await get(); msg = String(x?.StatusMessage ?? ''); return x?.Status; });
    return st === OK[kind] ? undefined : `${s.id} ended in ${st}${msg ? `: ${msg}` : ''}`;
  };
  switch (kind) {
    case 'fdl': {
      const x = (await c.send(new r53r.CreateFirewallDomainListCommand({ ...input, CreatorRequestId: rid() }))).FirewallDomainList!;
      cleanup.push(async () => {
        await c.send(new r53r.DeleteFirewallDomainListCommand({ FirewallDomainListId: x.Id }));
        await gone(async () => (await c.send(new r53r.GetFirewallDomainListCommand({ FirewallDomainListId: x.Id }))).FirewallDomainList?.Status);
      });
      put({ Id: x.Id, Arn: x.Arn }, x.Id!);
      if (sent.domains) await c.send(new r53r.UpdateFirewallDomainsCommand({ FirewallDomainListId: x.Id, Operation: 'ADD', Domains: sent.domains }));
      if (sent.domainFileUrl !== undefined) await c.send(new r53r.ImportFirewallDomainsCommand({ FirewallDomainListId: x.Id, Operation: 'REPLACE', DomainFileUrl: sent.domainFileUrl }));
      return { key: x.Id!, bad: await status(async () => (await c.send(new r53r.GetFirewallDomainListCommand({ FirewallDomainListId: x.Id }))).FirewallDomainList) };
    }
    case 'frg': {
      const x = (await c.send(new r53r.CreateFirewallRuleGroupCommand({ ...input, CreatorRequestId: rid() }))).FirewallRuleGroup!;
      cleanup.push(async () => {
        const rules = (await c.send(new r53r.ListFirewallRulesCommand({ FirewallRuleGroupId: x.Id, MaxResults: 100 }))).FirewallRules ?? [];
        for (const r of rules) {
          await c.send(new r53r.DeleteFirewallRuleCommand({
            FirewallRuleGroupId: x.Id, FirewallDomainListId: r.FirewallDomainListId, FirewallThreatProtectionId: r.FirewallThreatProtectionId, Qtype: r.Qtype,
          })).catch(() => undefined);
        }
        await c.send(new r53r.DeleteFirewallRuleGroupCommand({ FirewallRuleGroupId: x.Id }));
      });
      put({ Id: x.Id, Arn: x.Arn }, x.Id!);
      for (const r of sent.rules ?? []) await c.send(new r53r.CreateFirewallRuleCommand({ ...r, FirewallRuleGroupId: x.Id, CreatorRequestId: rid() } as any));
      return { key: x.Id!, bad: await status(async () => (await c.send(new r53r.GetFirewallRuleGroupCommand({ FirewallRuleGroupId: x.Id }))).FirewallRuleGroup) };
    }
    case 'frga': {
      const x = (await c.send(new r53r.AssociateFirewallRuleGroupCommand({ ...input, CreatorRequestId: rid() }))).FirewallRuleGroupAssociation!;
      const get = async () => (await c.send(new r53r.GetFirewallRuleGroupAssociationCommand({ FirewallRuleGroupAssociationId: x.Id }))).FirewallRuleGroupAssociation;
      cleanup.push(async () => {
        if ((await get().catch(() => undefined))?.MutationProtection === 'ENABLED') {
          await c.send(new r53r.UpdateFirewallRuleGroupAssociationCommand({ FirewallRuleGroupAssociationId: x.Id, MutationProtection: 'DISABLED' })).catch(() => undefined);
        }
        await c.send(new r53r.DisassociateFirewallRuleGroupCommand({ FirewallRuleGroupAssociationId: x.Id }));
        await gone(async () => (await get())?.Status);
      });
      put({ Id: x.Id, Arn: x.Arn }, x.Id!);
      return { key: x.Id!, bad: await status(get) };
    }
    case 'qlc': {
      const x = (await c.send(new r53r.CreateResolverQueryLogConfigCommand({ ...input, CreatorRequestId: rid() }))).ResolverQueryLogConfig!;
      const get = async () => (await c.send(new r53r.GetResolverQueryLogConfigCommand({ ResolverQueryLogConfigId: x.Id }))).ResolverQueryLogConfig;
      cleanup.push(async () => {
        await c.send(new r53r.DeleteResolverQueryLogConfigCommand({ ResolverQueryLogConfigId: x.Id }));
        await gone(async () => (await get())?.Status);
      });
      put({ Id: x.Id, Arn: x.Arn }, x.Id!);
      return { key: x.Id!, bad: await status(get) };
    }
    case 'qlca': {
      const x = (await c.send(new r53r.AssociateResolverQueryLogConfigCommand(input))).ResolverQueryLogConfigAssociation!;
      const get = async () => {
        const a = (await c.send(new r53r.GetResolverQueryLogConfigAssociationCommand({ ResolverQueryLogConfigAssociationId: x.Id }))).ResolverQueryLogConfigAssociation;
        return a ? { ...a, StatusMessage: a.ErrorMessage } : a;
      };
      cleanup.push(async () => {
        await c.send(new r53r.DisassociateResolverQueryLogConfigCommand({ ResolverQueryLogConfigId: input.ResolverQueryLogConfigId, ResourceId: input.ResourceId }));
        await gone(async () => (await get())?.Status);
      });
      put({ Id: x.Id }, x.Id!);
      return { key: x.Id!, bad: await status(get) };
    }
    case 'dnssec': {
      const x = (await c.send(new r53r.UpdateResolverDnssecConfigCommand(input))).ResolverDNSSECConfig!;
      const get = async () => {
        const d = (await c.send(new r53r.GetResolverDnssecConfigCommand({ ResourceId: input.ResourceId }))).ResolverDNSSECConfig;
        return d ? { Status: d.ValidationStatus } : d;
      };
      cleanup.push(async () => {
        await c.send(new r53r.UpdateResolverDnssecConfigCommand({ ResourceId: input.ResourceId, Validation: 'DISABLE' }));
        await settle(async () => (await get())?.Status);
      });
      put({ Id: x.Id }, x.Id!);
      return { key: String(input.ResourceId), bad: await status(get) };
    }
    case 'outpost': {
      const x = (await c.send(new r53r.CreateOutpostResolverCommand({ ...input, CreatorRequestId: rid() }))).OutpostResolver!;
      const get = async () => (await c.send(new r53r.GetOutpostResolverCommand({ Id: x.Id }))).OutpostResolver;
      cleanup.push(async () => {
        await c.send(new r53r.DeleteOutpostResolverCommand({ Id: x.Id }));
        await gone(async () => (await get())?.Status);
      });
      put({ Id: x.Id, Arn: x.Arn }, x.Id!);
      return { key: x.Id!, bad: await status(get) };
    }
    case 'endpoint': {
      const x = (await c.send(new r53r.CreateResolverEndpointCommand({ ...input, CreatorRequestId: rid() }))).ResolverEndpoint!;
      const get = async () => (await c.send(new r53r.GetResolverEndpointCommand({ ResolverEndpointId: x.Id }))).ResolverEndpoint;
      cleanup.push(async () => {
        await settle(async () => (await get())?.Status).catch(() => undefined);
        await c.send(new r53r.DeleteResolverEndpointCommand({ ResolverEndpointId: x.Id }));
        await gone(async () => (await get())?.Status);
      });
      put({ ResolverEndpointId: x.Id, Arn: x.Arn, HostVPCId: x.HostVPCId }, x.Id!);
      return { key: x.Id!, bad: await status(get) };
    }
    case 'rule': {
      const x = (await c.send(new r53r.CreateResolverRuleCommand({ ...input, CreatorRequestId: rid() }))).ResolverRule!;
      const get = async () => (await c.send(new r53r.GetResolverRuleCommand({ ResolverRuleId: x.Id }))).ResolverRule;
      cleanup.push(async () => {
        await c.send(new r53r.DeleteResolverRuleCommand({ ResolverRuleId: x.Id }));
        await gone(async () => (await get())?.Status);
      });
      put({ ResolverRuleId: x.Id, Arn: x.Arn }, x.Id!);
      return { key: x.Id!, bad: await status(get) };
    }
    default: {
      const x = (await c.send(new r53r.AssociateResolverRuleCommand(input))).ResolverRuleAssociation!;
      const get = async () => (await c.send(new r53r.GetResolverRuleAssociationCommand({ ResolverRuleAssociationId: x.Id }))).ResolverRuleAssociation;
      cleanup.push(async () => {
        await c.send(new r53r.DisassociateResolverRuleCommand({ ResolverRuleId: input.ResolverRuleId, VPCId: input.VPCId }));
        await gone(async () => (await get())?.Status);
      });
      put({ ResolverRuleAssociationId: x.Id }, x.Id!);
      return { key: x.Id!, bad: await status(get) };
    }
  }
}

/**
 * 取りこぼしを全部消す（関連付け -> ルール -> エンドポイント -> ファイアウォール -> クエリログ設定 -> DNSSEC）。
 * AWS 管理のドメインリストと自動定義のルールは消さない。このファミリーはエミュレータを専有する前提。
 */
export async function wipe(c: r53r.Route53ResolverClient): Promise<void> {
  const q = <T>(p: Promise<T>) => p.catch(() => undefined);
  for (const a of (await c.send(new r53r.ListResolverRuleAssociationsCommand({ MaxResults: 100 }))).ResolverRuleAssociations ?? []) {
    if (String(a.ResolverRuleId).startsWith('rslvr-autodefined')) continue;
    await q(c.send(new r53r.DisassociateResolverRuleCommand({ ResolverRuleId: a.ResolverRuleId, VPCId: a.VPCId })));
  }
  for (const a of (await c.send(new r53r.ListResolverQueryLogConfigAssociationsCommand({ MaxResults: 100 }))).ResolverQueryLogConfigAssociations ?? []) {
    await q(c.send(new r53r.DisassociateResolverQueryLogConfigCommand({ ResolverQueryLogConfigId: a.ResolverQueryLogConfigId, ResourceId: a.ResourceId })));
  }
  for (const a of (await c.send(new r53r.ListFirewallRuleGroupAssociationsCommand({ MaxResults: 100 }))).FirewallRuleGroupAssociations ?? []) {
    if (a.MutationProtection === 'ENABLED') await q(c.send(new r53r.UpdateFirewallRuleGroupAssociationCommand({ FirewallRuleGroupAssociationId: a.Id, MutationProtection: 'DISABLED' })));
    await q(c.send(new r53r.DisassociateFirewallRuleGroupCommand({ FirewallRuleGroupAssociationId: a.Id })));
  }
  for (const r of (await c.send(new r53r.ListResolverRulesCommand({ MaxResults: 100 }))).ResolverRules ?? []) {
    if (r.OwnerId === 'Route 53 Resolver' || String(r.Id).startsWith('rslvr-autodefined')) continue;
    await q(c.send(new r53r.DeleteResolverRuleCommand({ ResolverRuleId: r.Id })));
  }
  for (const e of (await c.send(new r53r.ListResolverEndpointsCommand({ MaxResults: 100 }))).ResolverEndpoints ?? []) {
    await q(c.send(new r53r.DeleteResolverEndpointCommand({ ResolverEndpointId: e.Id })));
  }
  for (const g of (await c.send(new r53r.ListFirewallRuleGroupsCommand({ MaxResults: 100 }))).FirewallRuleGroups ?? []) {
    for (const r of (await q(c.send(new r53r.ListFirewallRulesCommand({ FirewallRuleGroupId: g.Id, MaxResults: 100 }))))?.FirewallRules ?? []) {
      await q(c.send(new r53r.DeleteFirewallRuleCommand({
        FirewallRuleGroupId: g.Id, FirewallDomainListId: r.FirewallDomainListId, FirewallThreatProtectionId: r.FirewallThreatProtectionId, Qtype: r.Qtype,
      })));
    }
    await q(c.send(new r53r.DeleteFirewallRuleGroupCommand({ FirewallRuleGroupId: g.Id })));
  }
  for (const d of (await c.send(new r53r.ListFirewallDomainListsCommand({ MaxResults: 100 }))).FirewallDomainLists ?? []) {
    if (d.ManagedOwnerName) continue;
    await q(c.send(new r53r.DeleteFirewallDomainListCommand({ FirewallDomainListId: d.Id })));
  }
  for (const x of (await c.send(new r53r.ListResolverQueryLogConfigsCommand({ MaxResults: 100 }))).ResolverQueryLogConfigs ?? []) {
    await q(c.send(new r53r.DeleteResolverQueryLogConfigCommand({ ResolverQueryLogConfigId: x.Id })));
  }
  for (const d of (await c.send(new r53r.ListResolverDnssecConfigsCommand({ MaxResults: 100 }))).ResolverDnssecConfigs ?? []) {
    if (d.ValidationStatus === 'ENABLED' || d.ValidationStatus === 'ENABLING') await q(c.send(new r53r.UpdateResolverDnssecConfigCommand({ ResourceId: d.ResourceId, Validation: 'DISABLE' })));
  }
  for (const o of (await q(c.send(new r53r.ListOutpostResolversCommand({ MaxResults: 100 }))))?.OutpostResolvers ?? []) {
    await q(c.send(new r53r.DeleteOutpostResolverCommand({ Id: o.Id })));
  }
}

const sortedSet = (v: unknown) => [...new Set(Array.isArray(v) ? v.map(String) : [])].sort();

/** 往復比較の対象（送ったもののうち Get に戻るもの）。Tags / CreatorRequestId は戻らない。 */
export function roundTripView(kind: Kind, input: Record<string, any>): Record<string, any> {
  const v = clone(input);
  delete v.Tags;
  delete v.CreatorRequestId;
  if (kind === 'endpoint') {
    // IpAddresses は ListResolverEndpointIpAddresses、SecurityGroupIds / Protocols は集合で比べる
    delete v.IpAddresses;
    delete v.SecurityGroupIds;
    delete v.Protocols;
  }
  if (kind === 'qlca' || kind === 'dnssec') delete v.Validation;
  // ドメイン名は末尾のドットを足して返る（エミュレータで実測、2026-12-13。AWS も cdkpf-example.com. の形で返す）
  if (kind === 'rule') for (const k of ['DomainName', 'DelegationRecord']) if (typeof v[k] === 'string' && !v[k].endsWith('.')) v[k] = `${v[k]}.`;
  // ロググループの ARN（GetAtt Arn は末尾に :* が付く）を Get は :* なしで返す（エミュレータで実測、2026-12-13）
  if (kind === 'qlc' && typeof v.DestinationArn === 'string') v.DestinationArn = v.DestinationArn.replace(/^(arn:[^:]+:logs:.*):\*$/, '$1');
  return v;
}

export async function roundTrip(c: r53r.Route53ResolverClient, x: Created): Promise<string[]> {
  const kind = KIND_OF[x.step.type];
  const at = `${x.step.id}.`;
  const out: string[] = [];
  const input = x.sent.input;
  const cmp = (got: unknown) => out.push(...subsetMismatches(canonicalJson(roundTripView(kind, input)), canonicalJson(got ?? {}), at));
  switch (kind) {
    case 'fdl': {
      cmp((await c.send(new r53r.GetFirewallDomainListCommand({ FirewallDomainListId: x.key }))).FirewallDomainList);
      if (x.sent.domains) {
        const got = (await c.send(new r53r.ListFirewallDomainsCommand({ FirewallDomainListId: x.key, MaxResults: 1000 }))).Domains ?? [];
        const want = sortedSet(x.sent.domains.map((d) => d.toLowerCase().replace(/\.$/, '')));
        const have = sortedSet(got.map((d) => d.toLowerCase().replace(/\.$/, '')));
        if (JSON.stringify(want) !== JSON.stringify(have)) out.push(`${at}Domains: submitted ${JSON.stringify(x.sent.domains).slice(0, 200)} != returned ${JSON.stringify(got).slice(0, 200)}`);
      }
      return out;
    }
    case 'frg': {
      cmp((await c.send(new r53r.GetFirewallRuleGroupCommand({ FirewallRuleGroupId: x.key }))).FirewallRuleGroup);
      const got = (await c.send(new r53r.ListFirewallRulesCommand({ FirewallRuleGroupId: x.key, MaxResults: 100 }))).FirewallRules ?? [];
      const want = x.sent.rules ?? [];
      if (got.length !== want.length) out.push(`${at}FirewallRules: ${want.length} submitted != ${got.length} returned`);
      for (const [i, r] of want.entries()) {
        const g = got.find((y) => y.Priority === r.Priority && y.Name === r.Name) ?? got.find((y) => y.Priority === r.Priority);
        const want1 = typeof r.BlockOverrideDomain === 'string' && !r.BlockOverrideDomain.endsWith('.') ? { ...r, BlockOverrideDomain: `${r.BlockOverrideDomain}.` } : r;
        out.push(...subsetMismatches(canonicalJson(want1), canonicalJson(g ?? {}), `${at}FirewallRules[${i}].`));
      }
      return out;
    }
    case 'frga':
      cmp((await c.send(new r53r.GetFirewallRuleGroupAssociationCommand({ FirewallRuleGroupAssociationId: x.key }))).FirewallRuleGroupAssociation);
      return out;
    case 'qlc':
      cmp((await c.send(new r53r.GetResolverQueryLogConfigCommand({ ResolverQueryLogConfigId: x.key }))).ResolverQueryLogConfig);
      return out;
    case 'qlca':
      cmp((await c.send(new r53r.GetResolverQueryLogConfigAssociationCommand({ ResolverQueryLogConfigAssociationId: x.key }))).ResolverQueryLogConfigAssociation);
      return out;
    case 'dnssec':
      cmp((await c.send(new r53r.GetResolverDnssecConfigCommand({ ResourceId: x.key }))).ResolverDNSSECConfig);
      return out;
    case 'outpost':
      cmp((await c.send(new r53r.GetOutpostResolverCommand({ Id: x.key }))).OutpostResolver);
      return out;
    case 'endpoint': {
      const got = (await c.send(new r53r.GetResolverEndpointCommand({ ResolverEndpointId: x.key }))).ResolverEndpoint ?? {};
      cmp(got);
      if (input.SecurityGroupIds && JSON.stringify(sortedSet(input.SecurityGroupIds)) !== JSON.stringify(sortedSet(got.SecurityGroupIds))) {
        out.push(`${at}SecurityGroupIds: submitted ${JSON.stringify(input.SecurityGroupIds)} != returned ${JSON.stringify(got.SecurityGroupIds)}`);
      }
      if (input.Protocols && JSON.stringify(sortedSet(input.Protocols)) !== JSON.stringify(sortedSet(got.Protocols))) {
        out.push(`${at}Protocols: submitted ${JSON.stringify(input.Protocols)} != returned ${JSON.stringify(got.Protocols)}`);
      }
      const ips = (await c.send(new r53r.ListResolverEndpointIpAddressesCommand({ ResolverEndpointId: x.key, MaxResults: 100 }))).IpAddresses ?? [];
      const want: any[] = Array.isArray(input.IpAddresses) ? input.IpAddresses : [];
      if (ips.length !== want.length) out.push(`${at}IpAddresses: ${want.length} submitted != ${ips.length} returned`);
      for (const [i, w] of want.entries()) {
        const hit = ips.some((g) => g.SubnetId === w.SubnetId && (w.Ip === undefined || g.Ip === w.Ip) && (w.Ipv6 === undefined || g.Ipv6 === w.Ipv6));
        if (!hit) out.push(`${at}IpAddresses[${i}]: ${JSON.stringify(w)} not in ListResolverEndpointIpAddresses`);
      }
      return out;
    }
    case 'rule':
      cmp((await c.send(new r53r.GetResolverRuleCommand({ ResolverRuleId: x.key }))).ResolverRule);
      return out;
    default:
      cmp((await c.send(new r53r.GetResolverRuleAssociationCommand({ ResolverRuleAssociationId: x.key }))).ResolverRuleAssociation);
      return out;
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: ResolverApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.r;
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
  try {
    await wipe(c);
  } catch (e) {
    return fail('wipe', e);
  }
  const values: Record<string, string> = {};
  const names: Record<string, string> = {};
  const hex = randomBytes(4).toString('hex');
  for (const s of api.steps) names[TOKEN.name(s.id)] = `cdkpf-${s.id.toLowerCase().slice(0, 30)}-${hex}`;
  const stack = randomUUID();
  const created: Created[] = [];
  try {
    for (const s of api.steps) {
      let sent: Step;
      try {
        sent = replaceTokens(s, values, names, stack);
      } catch (e) {
        return fail(`tokens ${s.id}`, e);
      }
      const kind = KIND_OF[s.type];
      if (!kind) {
        try {
          await createPrereq(cs, s, sent.input, values, cleanup);
        } catch (e) {
          return fail(`prereq ${s.type} ${s.id}`, e);
        }
        continue;
      }
      let r: { key: string; bad?: string };
      try {
        r = await createResolver(c, kind, s, sent, values, cleanup);
      } catch (e) {
        return reject(e, `create ${s.id}`);
      }
      if (r.bad) return { outcome: 'rejected', errorCode: 'StatusFailed', errorMessage: r.bad };
      created.push({ step: s, sent, key: r.key });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        mismatches.push(...await roundTrip(c, x));
      } catch (e) {
        return fail(`get ${x.step.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする Resolver のリソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined);
  const differs = (x: string) => JSON.stringify(rs[x]) !== JSON.stringify(fs[x]);
  return [...ids.filter(differs), ...ids.filter((x) => !differs(x))];
}

type P = Record<string, any>;
type PathT = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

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

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  Direction: ['INBOUND', 'OUTBOUND', 'INBOUND_DELEGATION', 'inbound'],
  ResolverEndpointType: ['IPV4', 'IPV6', 'DUALSTACK', 'ipv4'],
  Protocols: ['Do53', 'DoH', 'DoH-FIPS', 'do53'],
  Protocol: ['Do53', 'DoH', 'DoH-FIPS', 'do53'],
  PreferredInstanceType: ['m5.large', 'c5.xlarge', 'x'],
  RuleType: ['FORWARD', 'SYSTEM', 'RECURSIVE', 'DELEGATE', 'forward'],
  Action: ['ALLOW', 'BLOCK', 'ALERT', 'allow'],
  BlockResponse: ['NODATA', 'NXDOMAIN', 'OVERRIDE', 'nodata'],
  BlockOverrideDnsType: ['CNAME', 'A', 'cname'],
  FirewallDomainRedirectionAction: ['INSPECT_REDIRECTION_DOMAIN', 'TRUST_REDIRECTION_DOMAIN', 'inspect'],
  Qtype: ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'TYPE65', 'TYPE0', 'TYPE65536', 'a', 'ANY', 'X'],
  DnsThreatProtection: ['DGA', 'DNS_TUNNELING', 'DICTIONARY_DGA', 'dga'],
  ConfidenceThreshold: ['LOW', 'MEDIUM', 'HIGH', 'low'],
  MutationProtection: ['ENABLED', 'DISABLED', 'enabled'],
};
/** 数値の項目ごとの境界（ドキュメントの範囲の両側）。 */
const BOUNDS: Record<string, number[]> = {
  Priority: [0, 1, 99, 100, 101, 9899, 9900, 9901, 10000],
  BlockOverrideTtl: [-1, 0, 604800, 604801],
  Port: [0, 1, 53, 65535, 65536],
  InstanceCount: [0, 1, 2, 4, 5],
};
/** 文字列の項目ごとの代表（書式・範囲の両側）。 */
const STRINGS: Record<string, string[]> = {
  Ip: ['10.0.0.53', '10.0.0.0', '10.0.0.255', '10.0.2.53', '192.168.0.1', '300.0.0.1', 'fd00::53', ''],
  Ipv6: ['fd00::53', '2600:1f18::53', '10.0.0.53', 'zz::1', ''],
  Port: ['53', '0', '65535', '65536', 'a', ''],
  DomainName: ['cdkpf-example.com', 'cdkpf-example.com.', '.', '*.example.com', 'a b.com', 'a'.repeat(64) + '.com', `${'a.'.repeat(127)}`, ''],
  DelegationRecord: ['cdkpf-example.com', 'sub.cdkpf-example.com.', 'a b', ''],
  ServerNameIndication: ['dns.example.com', 'a'.repeat(255), 'a'.repeat(256), ''],
  BlockOverrideDomain: ['example.com', 'example.com.', '*.example.com', 'a b', 'a'.repeat(256), ''],
  DomainFileUrl: ['s3://cdkpf-bucket/domains.txt', 'https://cdkpf-bucket.s3.amazonaws.com/domains.txt', 'cdkpf', ''],
  DestinationArn: [
    `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:/cdkpf/x`, 'arn:aws:s3:::cdkpf-bucket', `arn:aws:firehose:${REGION}:${EMULATOR_ACCOUNT}:deliverystream/cdkpf`,
    `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:cdkpf`, 'x', '',
  ],
  OutpostArn: [`arn:aws:outposts:${REGION}:${EMULATOR_ACCOUNT}:outpost/op-0123456789abcdef0`, 'x', ''],
  Name: ['n', 'a'.repeat(64), 'a'.repeat(65), 'a'.repeat(128), 'a'.repeat(129), 'a b', 'a/b', 'é', ''],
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
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const strs = STRINGS[key];
    if (strs) for (const e of strs) if (e !== v) yield ['format', setAt(base, at, e)];
    if (key === 'Domains') {
      for (const d of ['example.com', '*.example.com', 'a.*.com', '*', 'a b.com', 'EXAMPLE.COM', 'example.com.', `${'a'.repeat(64)}.com`, 'é.com', '-a.com', '']) {
        if (d !== v) yield ['format', setAt(base, at, d)];
      }
    }
    if (typeof v === 'string' && v !== '' && !enums && !strs) yield ['empty-string', setAt(base, at, '')];
  }
}

/** 項目を足す（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Record<Kind, [PathT, unknown[]][]>> = {
  fdl: [[['Domains'], [['cdkpf-example.com'], []]], [['DomainFileUrl'], ['s3://cdkpf-bucket/domains.txt']], [['Tags'], [[{ Key: 'k', Value: 'v' }]]]],
  frg: [[['Tags'], [[{ Key: 'k', Value: 'v' }]]]],
  frga: [[['MutationProtection'], ['ENABLED', 'DISABLED']], [['Name'], ['n']]],
  qlc: [[['Name'], ['n']]],
  qlca: [],
  dnssec: [],
  outpost: [],
  endpoint: [
    [['Name'], ['n']],
    [['Protocols'], [['Do53'], ['DoH'], ['DoH-FIPS'], ['Do53', 'DoH'], ['DoH', 'DoH-FIPS'], []]],
    [['ResolverEndpointType'], ['IPV4', 'IPV6', 'DUALSTACK']],
    [['Dns64Enabled'], [true, false]],
    [['Ipv6InternetAccessEnabled'], [true, false]],
    [['TargetNameServerMetricsEnabled'], [true, false]],
    [['RniEnhancedMetricsEnabled'], [true, false]],
    [['PreferredInstanceType'], ['m5.large']],
    [['OutpostArn'], [`arn:aws:outposts:${REGION}:${EMULATOR_ACCOUNT}:outpost/op-0123456789abcdef0`]],
  ],
  rule: [[['Name'], ['n']], [['DomainName'], ['cdkpf-example.com.']], [['DelegationRecord'], ['cdkpf-example.com.']]],
  ruleassoc: [[['Name'], ['n']]],
};

function* gAdds(kind: Kind, base: P): Gen {
  for (const [at, vals] of ADDS[kind]) {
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

/** リストの長さの境界（IpAddresses 1 と 7 以上、TargetIps 7、FirewallRules の項目の追加）。 */
function* gCounts(kind: Kind, base: P): Gen {
  if (kind === 'endpoint' && Array.isArray(base.IpAddresses) && base.IpAddresses.length) {
    yield ['count', { ...clone(base), IpAddresses: [base.IpAddresses[0]] }];
    yield ['count', { ...clone(base), IpAddresses: [] }];
  }
  if (kind === 'rule' && Array.isArray(base.TargetIps) && base.TargetIps.length) {
    const t = base.TargetIps[0];
    yield ['count', { ...clone(base), TargetIps: Array.from({ length: 6 }, (_x, i) => ({ ...clone(t), Ip: `10.0.0.${50 + i}` })) }];
    yield ['count', { ...clone(base), TargetIps: Array.from({ length: 7 }, (_x, i) => ({ ...clone(t), Ip: `10.0.0.${50 + i}` })) }];
    yield ['count', { ...clone(base), TargetIps: [] }];
  }
  if (kind === 'frg' && Array.isArray(base.FirewallRules) && base.FirewallRules.length) {
    const r = base.FirewallRules[0];
    const prio = typeof r.Priority === 'number' ? r.Priority : 100;
    yield ['count', { ...clone(base), FirewallRules: [...clone(base.FirewallRules), { ...clone(r), Priority: prio + 1 }] }];
    yield ['count', { ...clone(base), FirewallRules: [] }];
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

export const route53resolver: ApiFamily = {
  name: 'route53resolver',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-route53resolver-')).sort(),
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
      if (ft && ft.Type === pass.Resources[id].Type) for (const [k, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [k, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gValues, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gCounts(kind, base)) yield [k, withProps(pass, id, p)];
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
