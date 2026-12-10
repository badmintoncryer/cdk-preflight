/**
 * emulator-sweep の EC2 セキュリティグループ ファミリー
 * （AWS::EC2::SecurityGroup / SecurityGroupIngress / SecurityGroupEgress -> CreateSecurityGroup + Authorize*）。
 *
 * CloudFormation のスタックはデプロイしない。呼び出しごとに VPC を 1 つ作り（テンプレートの VpcId がリテラルか
 * 省略なら、それの代わり。省略は既定 VPC の代わり）、テンプレートが定義するものを順に作る:
 *   - AWS::EC2::VPC                     -> CreateVpc（CidrBlock だけ）
 *   - AWS::EC2::Subnet                  -> CreateSubnet（VpcId / CidrBlock / AvailabilityZone。Fn::Select [n, Fn::GetAZs ""] は
 *                                          us-east-1 の AZ 名に解く）。VPC を消すために消す
 *   - AWS::EC2::PrefixList              -> CreateManagedPrefixList（参照される前に作る）
 *   - AWS::EC2::SecurityGroup           -> CreateSecurityGroup（GroupName が無ければ CloudFormation と同じく名前を生成）、
 *                                          SecurityGroupEgress があれば既定の egress（-1, 0.0.0.0/0）を RevokeSecurityGroupEgress
 *                                          してから AuthorizeSecurityGroupEgress、SecurityGroupIngress は AuthorizeSecurityGroupIngress。
 *                                          どちらもリストの全要素を 1 回の呼び出しに（1 要素 = IpPermissions の 1 要素）。
 *                                          グループ同士の参照（SourceSecurityGroupId の Ref など）は参照先を先に作る
 *   - AWS::EC2::SecurityGroupIngress    -> AuthorizeSecurityGroupIngress（グループの後、テンプレート順）
 *   - AWS::EC2::SecurityGroupEgress     -> AuthorizeSecurityGroupEgress（同上）
 * セキュリティグループと規則の呼び出しで 1 つでも拒否されれば拒否（スタックと同じ）。VPC・サブネット・プレフィックスリストで
 * 失敗すれば inconclusive。
 *
 * 規則 1 つ -> IpPermission 1 つ:
 *   IpProtocol（整数リテラルは文字列に）/ FromPort / ToPort（数字の文字列リテラルは整数に）
 *   CidrIp -> IpRanges[{CidrIp, Description}]、CidrIpv6 -> Ipv6Ranges[{CidrIpv6, Description}]、
 *   SourcePrefixListId / DestinationPrefixListId -> PrefixListIds[{PrefixListId, Description}]、
 *   SourceSecurityGroupId / DestinationSecurityGroupId（+ SourceSecurityGroupOwnerId）-> UserIdGroupPairs[{GroupId, UserId, Description}]、
 *   SourceSecurityGroupName -> UserIdGroupPairs[{GroupName, UserId, Description}]
 * 送り先・送り元が 2 つ以上ある規則と、単体リソースで 1 つも無い規則は、CloudFormation のハンドラーが API を呼ぶ前に
 * 断る（"Both CidrIp and SourceSecurityGroup cannot be specified" / "Exactly one of ... must be specified"、実測は
 * pf-ec2-sg-source-exclusive の meta.yaml）ので MapperError。埋め込みの ingress で送り元が無いものはそのまま送る
 * （本物の CloudFormation はデプロイできた、同じ記録）。Description があって送り元が無い規則は、付ける先が無いので MapperError。
 * 写像表に無い項目、知らない組み込み関数とリソースタイプは MapperError（黙って捨てると、送っていない入力を
 * エミュレータが「受理した」ことになる）。
 *
 * 往復: DescribeSecurityGroups（名前・説明・VPC・タグ）と DescribeSecurityGroupRules（group-id で絞る）。送った規則を
 * 送り元 1 つ = 1 行に開き、同じ向き・プロトコル・ポート・送り元の行を探して Description を比べる。プロトコルは
 * 番号（6 / 17 / 1 / 58）を名前に、大文字を小文字にして比べ、tcp / udp / icmp / icmpv6 以外ではポートを比べない。
 * エラー文中の呼び出しごとの Id（VPC・グループ・プレフィックスリスト）は論理 Id に戻す。
 */
import { randomBytes } from 'crypto';
// client-ec2 は bundledDeps（quota worker 用）なので依存にある
import {
  AuthorizeSecurityGroupEgressCommand,
  AuthorizeSecurityGroupIngressCommand,
  CreateManagedPrefixListCommand,
  CreateSecurityGroupCommand,
  CreateSubnetCommand,
  CreateVpcCommand,
  DeleteManagedPrefixListCommand,
  DeleteSecurityGroupCommand,
  DeleteSubnetCommand,
  DeleteVpcCommand,
  DescribeManagedPrefixListsCommand,
  DescribeSecurityGroupRulesCommand,
  DescribeSecurityGroupsCommand,
  EC2Client,
  RevokeSecurityGroupEgressCommand,
  RevokeSecurityGroupIngressCommand,
} from '@aws-sdk/client-ec2';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- mapper

const REGION = 'us-east-1';
const SG_TYPE = 'AWS::EC2::SecurityGroup';
const IN_TYPE = 'AWS::EC2::SecurityGroupIngress';
const EG_TYPE = 'AWS::EC2::SecurityGroupEgress';
const VPC_TYPE = 'AWS::EC2::VPC';
const SUBNET_TYPE = 'AWS::EC2::Subnet';
const PL_TYPE = 'AWS::EC2::PrefixList';
/** 呼び出しごとに作る VPC（リテラル / 省略の VpcId の代わり）。 */
export const CALL_VPC = '<<vpc>>';
const ACCOUNT_TOKEN = '<<account>>';
const ref = (id: string) => `<<ref:${id}>>`;
const nameToken = (id: string) => `<<name:${id}>>`;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (isObj(v) && Object.keys(v).length === 1 && v.Ref === 'AWS::Region') return REGION;
  if (isObj(v) && Object.keys(v).length === 1 && v.Ref === 'AWS::AccountId') return ACCOUNT_TOKEN;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

/** Ref x / Fn::GetAtt [x, attr] / "x.attr" -> x（attr は attrs のどれか）。 */
function refTo(v: unknown, attrs: readonly string[]): string | undefined {
  if (!isObj(v) || Object.keys(v).length !== 1) return undefined;
  if (typeof v.Ref === 'string' && !v.Ref.startsWith('AWS::')) return v.Ref;
  const ga = v['Fn::GetAtt'];
  if (Array.isArray(ga) && ga.length === 2 && typeof ga[0] === 'string' && attrs.includes(ga[1])) return ga[0];
  if (typeof ga === 'string') { const [a, b] = ga.split('.'); if (b !== undefined && attrs.includes(b)) return a; }
  return undefined;
}

/** テンプレートのリソースへの参照なら占位文字列、リテラルならそのまま。 */
function idOrRef(v: unknown, resources: Record<string, any>, types: readonly string[], attrs: readonly string[], where: string): string {
  const r = refTo(v, attrs);
  if (r !== undefined) {
    const t = resources[r]?.Type;
    if (!types.includes(t)) throw new MapperError(`${where}: reference to ${r} (${t ?? 'not in the template'}), expected ${types.join(' / ')}`);
    return ref(r);
  }
  return str(v, where);
}

export type Permission = Record<string, any>;

const COMMON_RULE_FIELDS = ['IpProtocol', 'FromPort', 'ToPort', 'CidrIp', 'CidrIpv6', 'Description'];
const INGRESS_SOURCES = ['CidrIp', 'CidrIpv6', 'SourcePrefixListId', 'SourceSecurityGroupId', 'SourceSecurityGroupName'];
const EGRESS_DESTS = ['CidrIp', 'CidrIpv6', 'DestinationPrefixListId', 'DestinationSecurityGroupId'];
export const INGRESS_FIELDS = [...COMMON_RULE_FIELDS, 'SourcePrefixListId', 'SourceSecurityGroupId', 'SourceSecurityGroupName', 'SourceSecurityGroupOwnerId'];
export const EGRESS_FIELDS = [...COMMON_RULE_FIELDS, 'DestinationPrefixListId', 'DestinationSecurityGroupId'];

/** CloudFormation の規則 1 つ -> IpPermission 1 つ。 */
export function mapRule(r: unknown, egress: boolean, standalone: boolean, resources: Record<string, any>, where: string): Permission {
  if (!isObj(r)) throw new MapperError(`${where}: not an object`);
  only(r, [...(egress ? EGRESS_FIELDS : INGRESS_FIELDS), ...(standalone ? ['GroupId'] : [])], where);
  const sources = (egress ? EGRESS_DESTS : INGRESS_SOURCES).filter((k) => r[k] !== undefined);
  if (sources.length > 1) throw new MapperError(`${where}: ${sources.join(' + ')}: the CloudFormation handler rejects more than one source/destination before any API call`);
  if (sources.length === 0 && (egress || standalone)) throw new MapperError(`${where}: no source/destination: the CloudFormation handler requires exactly one before any API call`);
  if (r.SourceSecurityGroupOwnerId !== undefined && r.SourceSecurityGroupId === undefined && r.SourceSecurityGroupName === undefined) {
    throw new MapperError(`${where}: SourceSecurityGroupOwnerId without a source group`);
  }
  if (r.IpProtocol === undefined) throw new MapperError(`${where}: no IpProtocol`);
  const p: Permission = { IpProtocol: typeof r.IpProtocol === 'number' && Number.isInteger(r.IpProtocol) ? String(r.IpProtocol) : str(r.IpProtocol, `${where}.IpProtocol`) };
  if (r.FromPort !== undefined) p.FromPort = int(r.FromPort, `${where}.FromPort`);
  if (r.ToPort !== undefined) p.ToPort = int(r.ToPort, `${where}.ToPort`);
  const desc = r.Description === undefined ? {} : { Description: str(r.Description, `${where}.Description`) };
  const src = sources[0];
  if (src === undefined) {
    if (r.Description !== undefined) throw new MapperError(`${where}: Description without a source has no API field`);
    return p;
  }
  const v = r[src];
  const w = `${where}.${src}`;
  switch (src) {
    case 'CidrIp': p.IpRanges = [{ CidrIp: str(v, w), ...desc }]; break;
    case 'CidrIpv6': p.Ipv6Ranges = [{ CidrIpv6: str(v, w), ...desc }]; break;
    case 'SourcePrefixListId': case 'DestinationPrefixListId':
      p.PrefixListIds = [{ PrefixListId: idOrRef(v, resources, [PL_TYPE], ['PrefixListId'], w), ...desc }]; break;
    case 'SourceSecurityGroupId': case 'DestinationSecurityGroupId': case 'SourceSecurityGroupName': {
      const owner = r.SourceSecurityGroupOwnerId === undefined ? {} : { UserId: str(r.SourceSecurityGroupOwnerId, `${where}.SourceSecurityGroupOwnerId`) };
      const g = idOrRef(v, resources, [SG_TYPE], ['GroupId'], w);
      p.UserIdGroupPairs = [{ ...(src === 'SourceSecurityGroupName' ? { GroupName: g } : { GroupId: g }), ...owner, ...desc }];
      break;
    }
  }
  return p;
}

export interface GroupStep {
  readonly id: string;
  readonly input: { GroupName: string; Description: string; VpcId: string; TagSpecifications?: unknown[] };
  readonly ingress: Permission[];
  /** undefined = テンプレートが SecurityGroupEgress を書いていない（既定の egress を残す）。 */
  readonly egress?: Permission[];
}
export interface StandaloneStep { readonly id: string; readonly egress: boolean; readonly GroupId: string; readonly permission: Permission }
export interface SgPlan {
  readonly vpcs: Record<string, { CidrBlock: string }>;
  readonly subnets: Record<string, { VpcId: string; CidrBlock: string; AvailabilityZone?: string }>;
  readonly prefixLists: Record<string, Record<string, unknown>>;
  readonly groups: GroupStep[];
  readonly standalone: StandaloneStep[];
}

const RESOURCE_KEYS = ['Type', 'Properties', 'DependsOn'];
const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];

function az(v: unknown, where: string): string {
  if (isObj(v) && Array.isArray(v['Fn::Select'])) {
    const [i, list] = v['Fn::Select'];
    const getAzs = isObj(list) && Object.keys(list).length === 1 && (list['Fn::GetAZs'] === '' || (isObj(list['Fn::GetAZs']) && list['Fn::GetAZs'].Ref === 'AWS::Region'));
    if (getAzs && Number.isInteger(Number(i)) && AZS[Number(i)]) return AZS[Number(i)];
  }
  return str(v, where);
}

function tags(v: unknown, where: string): { Key: string; Value: string }[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((t, i) => {
    if (!isObj(t)) throw new MapperError(`${where}[${i}]: not an object`);
    only(t, ['Key', 'Value'], `${where}[${i}]`);
    return { Key: str(t.Key, `${where}[${i}].Key`), Value: str(t.Value, `${where}[${i}].Value`) };
  });
}

/** 文字列中の参照先（<<ref:X>>）を集める。 */
function refsIn(v: unknown): string[] {
  const out: string[] = [];
  JSON.stringify(v, (_k, x) => { if (typeof x === 'string') { const m = /^<<ref:(.+)>>$/.exec(x); if (m) out.push(m[1]); } return x; });
  return out;
}

export function plan(template: any): SgPlan {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const top = Object.keys(template ?? {}).filter((k) => !['Resources', 'AWSTemplateFormatVersion', 'Description'].includes(k));
  if (top.length) throw new MapperError(`unhandled template sections: ${top.sort().join(', ')}`);
  const vpcs: SgPlan['vpcs'] = {};
  const subnets: SgPlan['subnets'] = {};
  const prefixLists: SgPlan['prefixLists'] = {};
  const groups: Record<string, GroupStep> = {};
  const standalone: StandaloneStep[] = [];
  const vpcOf = (v: unknown, where: string) => (v === undefined || typeof v === 'string' ? CALL_VPC : idOrRef(v, resources, [VPC_TYPE], ['VpcId'], where));
  for (const [id, res] of Object.entries(resources)) {
    if (!isObj(res)) throw new MapperError(`${id}: not an object`);
    only(res, RESOURCE_KEYS, id);
    const p = res.Properties ?? {};
    if (!isObj(p)) throw new MapperError(`${id}.Properties: not an object`);
    const w = `${id}.Properties`;
    switch (res.Type) {
      case VPC_TYPE:
        only(p, ['CidrBlock'], w);
        vpcs[id] = { CidrBlock: str(p.CidrBlock, `${id}.CidrBlock`) };
        break;
      case SUBNET_TYPE:
        only(p, ['VpcId', 'CidrBlock', 'AvailabilityZone'], w);
        subnets[id] = {
          VpcId: idOrRef(p.VpcId, resources, [VPC_TYPE], ['VpcId'], `${id}.VpcId`),
          CidrBlock: str(p.CidrBlock, `${id}.CidrBlock`),
          ...(p.AvailabilityZone === undefined ? {} : { AvailabilityZone: az(p.AvailabilityZone, `${id}.AvailabilityZone`) }),
        };
        break;
      case PL_TYPE: {
        only(p, ['PrefixListName', 'AddressFamily', 'MaxEntries', 'Entries', 'Tags'], w);
        const entries = p.Entries ?? [];
        if (!Array.isArray(entries)) throw new MapperError(`${id}.Entries: not a list`);
        prefixLists[id] = {
          PrefixListName: str(p.PrefixListName, `${id}.PrefixListName`),
          AddressFamily: str(p.AddressFamily, `${id}.AddressFamily`),
          MaxEntries: int(p.MaxEntries, `${id}.MaxEntries`),
          ...(entries.length ? {
            Entries: entries.map((e: unknown, i: number) => {
              const ew = `${id}.Entries[${i}]`;
              if (!isObj(e)) throw new MapperError(`${ew}: not an object`);
              only(e, ['Cidr', 'Description'], ew);
              return { Cidr: str(e.Cidr, `${ew}.Cidr`), ...(e.Description === undefined ? {} : { Description: str(e.Description, `${ew}.Description`) }) };
            }),
          } : {}),
          ...(p.Tags === undefined ? {} : { TagSpecifications: [{ ResourceType: 'prefix-list', Tags: tags(p.Tags, `${id}.Tags`) }] }),
        };
        break;
      }
      case SG_TYPE: {
        only(p, ['GroupDescription', 'GroupName', 'VpcId', 'SecurityGroupIngress', 'SecurityGroupEgress', 'Tags'], w);
        const list = (k: string, egress: boolean): Permission[] => {
          const l = p[k];
          if (!Array.isArray(l)) throw new MapperError(`${id}.${k}: not a list`);
          return l.map((r: unknown, i: number) => mapRule(r, egress, false, resources, `${id}.${k}[${i}]`));
        };
        groups[id] = {
          id,
          input: {
            GroupName: p.GroupName === undefined ? nameToken(id) : str(p.GroupName, `${id}.GroupName`),
            Description: str(p.GroupDescription, `${id}.GroupDescription`),
            VpcId: vpcOf(p.VpcId, `${id}.VpcId`),
            ...(p.Tags === undefined ? {} : { TagSpecifications: [{ ResourceType: 'security-group', Tags: tags(p.Tags, `${id}.Tags`) }] }),
          },
          ingress: p.SecurityGroupIngress === undefined ? [] : list('SecurityGroupIngress', false),
          ...(p.SecurityGroupEgress === undefined ? {} : { egress: list('SecurityGroupEgress', true) }),
        };
        break;
      }
      case IN_TYPE: case EG_TYPE: {
        const egress = res.Type === EG_TYPE;
        if (p.GroupId === undefined) throw new MapperError(`${id}: no GroupId (GroupName addresses default-VPC groups only and is not mapped)`);
        standalone.push({
          id,
          egress,
          GroupId: idOrRef(p.GroupId, resources, [SG_TYPE], ['GroupId'], `${id}.GroupId`),
          permission: mapRule(p, egress, true, resources, id),
        });
        break;
      }
      default:
        throw new MapperError(`resource ${id}: type ${res.Type} is not mapped`);
    }
  }
  if (!Object.keys(groups).length && !standalone.length) throw new MapperError('no security group or security group rule in the template');

  // 参照先のグループを先に（CloudFormation の依存順と同じ）
  const order: GroupStep[] = [];
  const visit = (id: string, path: string[]) => {
    if (order.some((g) => g.id === id)) return;
    if (path.includes(id)) throw new MapperError(`reference cycle between security groups: ${[...path, id].join(' -> ')}`);
    for (const d of refsIn([groups[id].ingress, groups[id].egress])) if (groups[d]) visit(d, [...path, id]);
    order.push(groups[id]);
  };
  for (const id of Object.keys(groups)) visit(id, []);
  return { vpcs, subnets, prefixLists, groups: order, standalone };
}

export function toApiInput(template: any): unknown {
  const p = plan(template);
  return {
    ...(Object.keys(p.vpcs).length ? { Vpcs: p.vpcs } : {}),
    ...(Object.keys(p.subnets).length ? { Subnets: p.subnets } : {}),
    ...(Object.keys(p.prefixLists).length ? { PrefixLists: p.prefixLists } : {}),
    SecurityGroups: p.groups.map((g) => ({
      CreateSecurityGroup: g.input,
      ...(g.egress === undefined ? {} : { RevokeDefaultEgress: true, AuthorizeSecurityGroupEgress: g.egress }),
      ...(g.ingress.length ? { AuthorizeSecurityGroupIngress: g.ingress } : {}),
    })),
    ...(p.standalone.length ? {
      Rules: p.standalone.map((s) => ({ [s.egress ? 'AuthorizeSecurityGroupEgress' : 'AuthorizeSecurityGroupIngress']: { GroupId: s.GroupId, IpPermissions: [s.permission] } })),
    } : {}),
  };
}

/** 占位文字列を実 Id に置き換える。 */
export function substitute<T>(v: T, ids: Record<string, string>): T {
  return JSON.parse(JSON.stringify(v), (_k, x) => {
    if (typeof x !== 'string') return x;
    const m = /^<<(?:ref|name):(.+)>>$/.exec(x);
    if (m) {
      const key = x.startsWith('<<name:') ? x : m[1];
      if (ids[key] === undefined) throw new Error(`no id for ${m[1]}`);
      return ids[key];
    }
    if (x === CALL_VPC || x === ACCOUNT_TOKEN) {
      if (ids[x] === undefined) throw new Error(`no id for ${x}`);
      return ids[x];
    }
    return x;
  });
}

// ---------------------------------------------------------------- round trip

const PROTO_NAMES: Record<string, string> = { 6: 'tcp', 17: 'udp', 1: 'icmp', 58: 'icmpv6' };
export const normProto = (p: unknown) => { const s = String(p ?? '').toLowerCase(); return PROTO_NAMES[s] ?? s; };
const PORTED = ['tcp', 'udp', 'icmp', 'icmpv6'];

export interface RuleRow { IsEgress: boolean; IpProtocol: string; FromPort?: number; ToPort?: number; source: string; Description?: string }

/** IpPermission を送り元 1 つ = 1 行に開く（DescribeSecurityGroupRules の形と比べるため）。 */
export function permissionRows(p: Permission, egress: boolean): RuleRow[] {
  const proto = normProto(p.IpProtocol);
  const base = { IsEgress: egress, IpProtocol: proto, ...(PORTED.includes(proto) ? { FromPort: p.FromPort, ToPort: p.ToPort } : {}) };
  const row = (source: string, d: any): RuleRow => ({ ...base, source, ...(d.Description === undefined ? {} : { Description: d.Description }) });
  return [
    ...(p.IpRanges ?? []).map((r: any) => row(`cidr:${r.CidrIp}`, r)),
    ...(p.Ipv6Ranges ?? []).map((r: any) => row(`cidr6:${r.CidrIpv6}`, r)),
    ...(p.PrefixListIds ?? []).map((r: any) => row(`pl:${r.PrefixListId}`, r)),
    ...(p.UserIdGroupPairs ?? []).map((r: any) => row(`sg:${r.GroupId ?? r.GroupName}`, r)),
  ];
}

export function describedRow(r: any): RuleRow {
  const proto = normProto(r.IpProtocol);
  const g = r.ReferencedGroupInfo?.GroupId;
  const source = r.CidrIpv4 !== undefined ? `cidr:${r.CidrIpv4}` : r.CidrIpv6 !== undefined ? `cidr6:${r.CidrIpv6}`
    : r.PrefixListId !== undefined ? `pl:${r.PrefixListId}` : `sg:${g}`;
  return {
    IsEgress: !!r.IsEgress, IpProtocol: proto,
    ...(PORTED.includes(proto) ? { FromPort: r.FromPort, ToPort: r.ToPort } : {}),
    source, ...(r.Description === undefined ? {} : { Description: r.Description }),
  };
}

/** 送った行がすべて戻ったか（nameToId: GroupName で送った参照を GroupId に読み替える）。 */
export function ruleMismatches(sent: RuleRow[], got: RuleRow[], where: string, nameToId: Record<string, string> = {}): string[] {
  const out: string[] = [];
  const key = (r: RuleRow) => JSON.stringify([r.IsEgress, r.IpProtocol, r.FromPort ?? null, r.ToPort ?? null, r.source]);
  for (const s0 of sent) {
    const s = s0.source.startsWith('sg:') && nameToId[s0.source.slice(3)] ? { ...s0, source: `sg:${nameToId[s0.source.slice(3)]}` } : s0;
    const m = got.find((g) => key(g) === key(s));
    if (!m) { out.push(`${where}: rule ${key(s)} missing in DescribeSecurityGroupRules`); continue; }
    if ((s.Description ?? '') !== (m.Description ?? '')) out.push(`${where}: rule ${key(s)} Description ${JSON.stringify(s.Description)} != ${JSON.stringify(m.Description)}`);
  }
  return out;
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, EC2Client>();
function sdk(conn: EmulatorConnection): EC2Client {
  let c = clients.get(conn);
  if (!c) {
    c = new EC2Client(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

/** エラー文中の呼び出しごとの Id を占位名に戻す（資格判定と最小化が文面の一致で判断するため）。 */
export function maskIds(message: string, ids: Record<string, string>): string {
  let m = message;
  const entries = Object.entries(ids).filter(([, v]) => v && v.length > 3).sort((a, b) => b[1].length - a[1].length);
  for (const [k, v] of entries) {
    const label = k === CALL_VPC ? '<vpc>' : k === ACCOUNT_TOKEN ? '<account>' : k.startsWith('<<name:') ? `<name:${k.slice(7, -2)}>` : `<${k}>`;
    m = m.split(v).join(label);
  }
  return m;
}

const DEFAULT_EGRESS = { IpProtocol: '-1', IpRanges: [{ CidrIp: '0.0.0.0/0' }] };

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let p: SgPlan;
  try {
    p = plan(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const ec2 = sdk(conn);
  const ids: Record<string, string> = {};
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: maskIds(se?.message ?? String(e?.message ?? e), ids) };
  };
  const rejected = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: maskIds(se.message, ids) };
  };
  const createdVpcs: string[] = [];
  const createdSubnets: string[] = [];
  const createdLists: string[] = [];
  const createdGroups: string[] = [];
  try {
    try {
      const r = await ec2.send(new CreateVpcCommand({ CidrBlock: '10.255.0.0/16' }));
      ids[CALL_VPC] = r.Vpc!.VpcId!;
      createdVpcs.push(ids[CALL_VPC]);
      ids[ACCOUNT_TOKEN] = r.Vpc!.OwnerId ?? '000000000000';
    } catch (e) { return fail('prerequisite call VPC', e); }
    for (const [id, v] of Object.entries(p.vpcs)) {
      try {
        const r = await ec2.send(new CreateVpcCommand({ CidrBlock: v.CidrBlock }));
        ids[id] = r.Vpc!.VpcId!;
        createdVpcs.push(ids[id]);
      } catch (e) { return fail(`prerequisite ${id}`, e); }
    }
    for (const [id, s] of Object.entries(p.subnets)) {
      try {
        const r = await ec2.send(new CreateSubnetCommand(substitute(s, ids)));
        ids[id] = r.Subnet!.SubnetId!;
        createdSubnets.push(ids[id]);
      } catch (e) { return fail(`prerequisite ${id}`, e); }
    }
    for (const [id, l] of Object.entries(p.prefixLists)) {
      try {
        const r = await ec2.send(new CreateManagedPrefixListCommand(substitute(l, ids) as any));
        ids[id] = r.PrefixList!.PrefixListId!;
        createdLists.push(ids[id]);
        for (let i = 0; i < 20; i++) {
          const d = await ec2.send(new DescribeManagedPrefixListsCommand({ PrefixListIds: [ids[id]] }));
          const st = d.PrefixLists?.[0]?.State;
          if (st === 'create-complete') break;
          if (st && /fail/.test(st)) throw new Error(`${id}: prefix list state ${st}`);
          await new Promise((res) => setTimeout(res, 250));
        }
      } catch (e) { return fail(`prerequisite ${id}`, e); }
    }
    for (const g of p.groups) ids[nameToken(g.id)] = `cdkpf-${g.id}-${randomBytes(6).toString('hex')}`;
    for (const g of p.groups) {
      try {
        const r = await ec2.send(new CreateSecurityGroupCommand(substitute(g.input, ids) as any));
        ids[g.id] = r.GroupId!;
        createdGroups.push(ids[g.id]);
      } catch (e) { return rejected(`create ${g.id}`, e); }
      if (g.egress !== undefined) {
        try {
          await ec2.send(new RevokeSecurityGroupEgressCommand({ GroupId: ids[g.id], IpPermissions: [DEFAULT_EGRESS] }));
        } catch (e) { return fail(`revoke default egress ${g.id}`, e); }
        if (g.egress.length) {
          try {
            await ec2.send(new AuthorizeSecurityGroupEgressCommand({ GroupId: ids[g.id], IpPermissions: substitute(g.egress, ids) as any }));
          } catch (e) { return rejected(`egress ${g.id}`, e); }
        }
      }
      if (g.ingress.length) {
        try {
          await ec2.send(new AuthorizeSecurityGroupIngressCommand({ GroupId: ids[g.id], IpPermissions: substitute(g.ingress, ids) as any }));
        } catch (e) { return rejected(`ingress ${g.id}`, e); }
      }
    }
    for (const s of p.standalone) {
      const input = { GroupId: substitute(s.GroupId, ids), IpPermissions: [substitute(s.permission, ids)] } as any;
      try {
        if (s.egress) await ec2.send(new AuthorizeSecurityGroupEgressCommand(input)); else await ec2.send(new AuthorizeSecurityGroupIngressCommand(input));
      } catch (e) { return rejected(`${s.egress ? 'egress' : 'ingress'} ${s.id}`, e); }
    }

    // 読み戻し
    const mismatches: string[] = [];
    let described: any[];
    try {
      described = createdGroups.length ? (await ec2.send(new DescribeSecurityGroupsCommand({ GroupIds: createdGroups }))).SecurityGroups ?? [] : [];
    } catch (e) { return fail('describe_security_groups', e); }
    const nameToId: Record<string, string> = {};
    for (const d of described) if (d.GroupName && d.GroupId) nameToId[d.GroupName] = d.GroupId;
    for (const g of p.groups) {
      const d = described.find((x) => x.GroupId === ids[g.id]);
      if (!d) { mismatches.push(`${g.id}: missing in DescribeSecurityGroups`); continue; }
      const input = substitute(g.input, ids);
      const sent: Record<string, unknown> = { GroupName: input.GroupName, Description: input.Description, VpcId: input.VpcId };
      const got: Record<string, unknown> = { GroupName: d.GroupName, Description: d.Description, VpcId: d.VpcId };
      mismatches.push(...subsetMismatches(canonicalJson(sent), canonicalJson(got), `${g.id}: `));
      for (const t of (input.TagSpecifications?.[0] as any)?.Tags ?? []) {
        if (!(d.Tags ?? []).some((x: any) => x.Key === t.Key && x.Value === t.Value)) mismatches.push(`${g.id}: tag ${t.Key} missing in DescribeSecurityGroups`);
      }
    }
    for (const gid of [...new Set([...p.groups.map((g) => g.id), ...p.standalone.map((s) => s.GroupId).filter((x) => /^<<ref:/.test(x)).map((x) => x.slice(6, -2))])]) {
      if (!ids[gid]) continue;
      let rules: any[];
      try {
        rules = (await ec2.send(new DescribeSecurityGroupRulesCommand({ Filters: [{ Name: 'group-id', Values: [ids[gid]] }], MaxResults: 1000 }))).SecurityGroupRules ?? [];
      } catch (e) { return fail('describe_security_group_rules', e); }
      const g = p.groups.find((x) => x.id === gid);
      const sent: RuleRow[] = [
        ...(g ? substitute(g.ingress, ids).flatMap((x) => permissionRows(x, false)) : []),
        ...(g?.egress ? substitute(g.egress, ids).flatMap((x) => permissionRows(x, true)) : []),
        ...p.standalone.filter((s) => s.GroupId === ref(gid)).flatMap((s) => permissionRows(substitute(s.permission, ids), s.egress)),
      ];
      mismatches.push(...ruleMismatches(sent, rules.map(describedRow), gid, nameToId).map((m) => maskIds(m, ids)));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    // グループ同士の参照があると消せないので、先に全規則を外す
    for (const gid of createdGroups) {
      try {
        const d = (await ec2.send(new DescribeSecurityGroupsCommand({ GroupIds: [gid] }))).SecurityGroups?.[0];
        if (d?.IpPermissions?.length) await ec2.send(new RevokeSecurityGroupIngressCommand({ GroupId: gid, IpPermissions: d.IpPermissions })).catch(() => undefined);
        if (d?.IpPermissionsEgress?.length) await ec2.send(new RevokeSecurityGroupEgressCommand({ GroupId: gid, IpPermissions: d.IpPermissionsEgress })).catch(() => undefined);
      } catch { /* 後片付けの失敗は判定に影響させない */ }
    }
    for (const gid of createdGroups) await ec2.send(new DeleteSecurityGroupCommand({ GroupId: gid })).catch(() => undefined);
    for (const id of createdLists) await ec2.send(new DeleteManagedPrefixListCommand({ PrefixListId: id })).catch(() => undefined);
    for (const id of createdSubnets) await ec2.send(new DeleteSubnetCommand({ SubnetId: id })).catch(() => undefined);
    for (const id of createdVpcs) await ec2.send(new DeleteVpcCommand({ VpcId: id })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- mutants

/** 規則の在処: 埋め込み（グループ + リスト + 位置）か単体リソース。 */
export type RulePath = { readonly res: string; readonly list?: 'SecurityGroupIngress' | 'SecurityGroupEgress'; readonly index?: number };

export function rulePaths(template: any): RulePath[] {
  const out: RulePath[] = [];
  for (const [id, res] of Object.entries<any>(template?.Resources ?? {})) {
    if (res?.Type === SG_TYPE) {
      for (const list of ['SecurityGroupIngress', 'SecurityGroupEgress'] as const) {
        const l = res.Properties?.[list];
        if (Array.isArray(l)) l.forEach((_r, index) => out.push({ res: id, list, index }));
      }
    } else if (res?.Type === IN_TYPE || res?.Type === EG_TYPE) {
      out.push({ res: id });
    }
  }
  return out;
}

const isEgressPath = (t: any, at: RulePath) => (at.list ? at.list === 'SecurityGroupEgress' : t.Resources[at.res].Type === EG_TYPE);

export function ruleAt(template: any, at: RulePath): Record<string, any> {
  const p = template.Resources[at.res].Properties;
  if (at.list) return p[at.list][at.index!];
  const { GroupId: _g, ...rule } = p;
  return rule;
}

export function withRule(template: any, at: RulePath, rule: Record<string, any>): any {
  const t = clone(template);
  const p = t.Resources[at.res].Properties;
  if (at.list) p[at.list][at.index!] = clone(rule);
  else t.Resources[at.res].Properties = { GroupId: p.GroupId, ...clone(rule) };
  return t;
}

const groupIds = (t: any) => Object.keys(t?.Resources ?? {}).filter((id) => t.Resources[id]?.Type === SG_TYPE);

type Gen = Iterable<readonly [string, any]>;
type Rule = Record<string, any>;

const SOURCE_KEYS = ['CidrIp', 'CidrIpv6', 'SourcePrefixListId', 'SourceSecurityGroupId', 'SourceSecurityGroupName', 'SourceSecurityGroupOwnerId',
  'DestinationPrefixListId', 'DestinationSecurityGroupId'];
const withSource = (r: Rule, src: Rule): Rule => {
  const o: Rule = {};
  for (const [k, v] of Object.entries(r)) if (!SOURCE_KEYS.includes(k)) o[k] = v;
  return { ...o, ...src };
};

const PROTOCOLS: (string | number)[] = ['tcp', 'udp', 'icmp', 'icmpv6', '-1', '6', '17', '1', '58', 6, -1, 'TCP', 'all', '50', '47', '0', '255', '256', 'foo', ''];
const PORTS = [-2, -1, 0, 1, 22, 1023, 65535, 65536];
const ICMP = [-2, -1, 0, 8, 254, 255, 256];
export const CIDRS = ['0.0.0.0/0', '10.0.0.0/8', '10.0.0.1/8', '10.0.0.0/32', '10.0.0.0/33', '10.0.0.256/24', '10.0.0/24', '10.0.0.0', '10.0.0.0/-1',
  '010.0.0.0/8', ' 10.0.0.0/8', '10.0.0.0/08', '::/0', 'abc', ''];
export const CIDRS6 = ['::/0', '2001:db8::/32', '2001:db8::1/32', '2001:db8::/128', '2001:db8::/129', '2001:db8::', '2001:DB8::/32', '10.0.0.0/8', 'gggg::/16', ''];
export const DESCRIPTIONS = ['', 'a', 'x'.repeat(255), 'x'.repeat(256), 'tab\there', 'quote"here', "it's", 'back\\slash', 'less<than', 'café', 'テスト',
  'a?b', 'a%b', 'a|b', 'a^b', 'a~b', 'a`b', '._-:/()#,@[]+=&;{}!$*', ' leading', 'new\nline'];
export const GROUP_NAMES = ['default', 'Default', 'DEFAULT', 'sg-x', 'SG-x', 'Sg-x', 'sg', 'sg-', 'sgx', 'x-sg-y', 'a', 'n'.repeat(255), 'n'.repeat(256),
  '', ' ', 'café', 'グループ', 'a b', 'a/b', 'a*b', 'a<b', 'a"b'];
export const GROUP_DESCRIPTIONS = ['d', 'd'.repeat(255), 'd'.repeat(256), '', 'café', 'a<b', 'tab\there'];

function* gRuleValues(t: any, at: RulePath): Gen {
  const r = ruleAt(t, at);
  const egress = isEgressPath(t, at);
  const put = (kind: string, n: Rule): readonly [string, any] => [kind, withRule(t, at, n)];
  for (const p of PROTOCOLS) yield put('protocol', { ...r, IpProtocol: p });
  for (const f of PORTS) yield put('port', { ...r, FromPort: f });
  for (const to of PORTS) yield put('port', { ...r, ToPort: to });
  for (const proto of ['tcp', 'udp']) {
    for (const [f, to] of [[0, 65535], [80, 79], [65535, 65534], [65535, 65535], [-1, -1], [-1, 80], [80, -1], [0, 0], [65536, 65536]]) yield put('port-range', { ...r, IpProtocol: proto, FromPort: f, ToPort: to });
    yield put('port-range', { ...r, IpProtocol: proto, FromPort: 80 });
    { const n: Rule = { ...r, IpProtocol: proto }; delete n.FromPort; delete n.ToPort; yield put('port-range', n); }
  }
  for (const proto of ['icmp', 'icmpv6', '1', '58']) {
    for (const ty of ICMP) for (const c of [-1, 0, 255]) yield put('icmp', { ...r, IpProtocol: proto, FromPort: ty, ToPort: c });
    for (const c of ICMP) yield put('icmp', { ...r, IpProtocol: proto, FromPort: 8, ToPort: c });
    { const n: Rule = { ...r, IpProtocol: proto }; delete n.FromPort; delete n.ToPort; yield put('icmp', n); }
  }
  for (const proto of ['-1', '50']) for (const [f, to] of [[-1, -1], [0, 65535], [80, 80], [80, 79]]) yield put('all-protocol-ports', { ...r, IpProtocol: proto, FromPort: f, ToPort: to });
  for (const c of CIDRS) yield put('cidr', withSource(r, { CidrIp: c }));
  for (const c of CIDRS6) yield put('cidr6', withSource(r, { CidrIpv6: c }));
  for (const d of DESCRIPTIONS) yield put('description', { ...r, Description: d });
  // 送り元 / 送り先の付け替え（グループ参照、存在しない Id、プレフィックスリスト）
  const groups = groupIds(t).filter((g) => g !== at.res);
  const gKey = egress ? 'DestinationSecurityGroupId' : 'SourceSecurityGroupId';
  const plKey = egress ? 'DestinationPrefixListId' : 'SourcePrefixListId';
  for (const g of groups) {
    yield put('source', withSource(r, { [gKey]: { Ref: g } }));
    yield put('source', withSource(r, { [gKey]: { 'Fn::GetAtt': [g, 'GroupId'] } }));
    if (!egress) {
      yield put('source', withSource(r, { SourceSecurityGroupId: { Ref: g }, SourceSecurityGroupOwnerId: { Ref: 'AWS::AccountId' } }));
      yield put('source', withSource(r, { SourceSecurityGroupId: { Ref: g }, SourceSecurityGroupOwnerId: '111122223333' }));
    }
  }
  for (const lit of ['sg-12345678', 'sg-0123456789abcdef0', 'sg-x', '']) yield put('source', withSource(r, { [gKey]: lit }));
  for (const lit of ['pl-12345678', 'pl-x', '']) yield put('source', withSource(r, { [plKey]: lit }));
  if (!egress) for (const n of ['default', 'nope']) yield put('source', withSource(r, { SourceSecurityGroupName: n }));
  // 項目の省略
  for (const k of Object.keys(r)) { const n = { ...r }; delete n[k]; yield put('omission', n); }
}

function* gGroupValues(t: any, g: string): Gen {
  const set = (kind: string, k: string, v: unknown): readonly [string, any] => {
    const n = clone(t);
    if (v === undefined) delete n.Resources[g].Properties[k]; else n.Resources[g].Properties[k] = v;
    return [kind, n];
  };
  for (const name of GROUP_NAMES) yield set('group-name', 'GroupName', name);
  yield set('group-name', 'GroupName', undefined);
  for (const d of GROUP_DESCRIPTIONS) yield set('group-description', 'GroupDescription', d);
  yield set('vpc', 'VpcId', undefined);
  yield set('vpc', 'VpcId', 'vpc-4331593e');
  yield set('tags', 'Tags', [{ Key: 'k', Value: 'v' }]);
  yield set('tags', 'Tags', [{ Key: 'aws:x', Value: 'v' }]);
  yield set('tags', 'Tags', [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }]);
  const p = t.Resources[g].Properties ?? {};
  // 規則リストの組み替え: 複製、空リスト、既定の egress と同じ規則、上限付近の件数
  for (const list of ['SecurityGroupIngress', 'SecurityGroupEgress']) {
    const l: Rule[] | undefined = p[list];
    if (Array.isArray(l) && l.length) {
      yield set('duplication', list, [...l, clone(l[0])]);
      yield set('duplication', list, [...l, { ...clone(l[0]), Description: 'other' }]);
    }
    yield set('empty-list', list, []);
  }
  yield set('egress', 'SecurityGroupEgress', [{ IpProtocol: '-1', CidrIp: '0.0.0.0/0' }]);
  yield set('egress', 'SecurityGroupEgress', [{ IpProtocol: '-1', CidrIp: '0.0.0.0/0' }, { IpProtocol: '-1', CidrIp: '0.0.0.0/0' }]);
  yield set('egress', 'SecurityGroupEgress', [{ IpProtocol: 'tcp', FromPort: 443, ToPort: 443, CidrIp: '0.0.0.0/0' }]);
  yield set('egress', 'SecurityGroupEgress', [{ IpProtocol: '-1', CidrIpv6: '::/0' }]);
  yield set('egress', 'SecurityGroupEgress', [{ IpProtocol: 'icmp', FromPort: -1, ToPort: -1, DestinationSecurityGroupId: { Ref: g } }]);
  for (const n of [59, 60, 61]) {
    yield set('rule-count', 'SecurityGroupIngress', Array.from({ length: n }, (_, i) => ({ IpProtocol: 'tcp', FromPort: 1000 + i, ToPort: 1000 + i, CidrIp: '10.0.0.0/8' })));
  }
  yield set('rule-count', 'SecurityGroupIngress', Array.from({ length: 61 }, (_, i) => ({ IpProtocol: 'tcp', FromPort: 80, ToPort: 80, CidrIp: `10.0.${i}.0/24` })));
  yield set('self-source', 'SecurityGroupIngress', [...(p.SecurityGroupIngress ?? []), { IpProtocol: 'tcp', FromPort: 80, ToPort: 80, SourceSecurityGroupId: { 'Fn::GetAtt': [g, 'GroupId'] } }]);
}

/** 単体リソースの追加（グループへの Ref で）と、既存の単体リソースの複製。 */
function* gStandalone(t: any): Gen {
  for (const g of groupIds(t)) {
    for (const [type, rule] of [
      [IN_TYPE, { IpProtocol: 'tcp', FromPort: 443, ToPort: 443, CidrIp: '10.0.0.0/8' }],
      [EG_TYPE, { IpProtocol: 'tcp', FromPort: 443, ToPort: 443, CidrIp: '10.0.0.0/8' }],
      [EG_TYPE, { IpProtocol: '-1', CidrIp: '0.0.0.0/0' }],
      [IN_TYPE, { IpProtocol: 'tcp', FromPort: 443, ToPort: 443, SourceSecurityGroupId: { Ref: g } }],
    ] as const) {
      const n = clone(t);
      n.Resources.CdkpfExtraRule = { Type: type, Properties: { GroupId: { Ref: g }, ...rule } };
      yield ['standalone-added', n];
    }
    // 埋め込みの規則を単体リソースにも
    const l = t.Resources[g].Properties?.SecurityGroupIngress;
    if (Array.isArray(l) && l.length) {
      const n = clone(t);
      n.Resources.CdkpfExtraRule = { Type: IN_TYPE, Properties: { GroupId: { Ref: g }, ...clone(l[0]) } };
      yield ['standalone-duplicate', n];
    }
  }
  for (const [id, res] of Object.entries<any>(t.Resources ?? {})) {
    if (res?.Type !== IN_TYPE && res?.Type !== EG_TYPE) continue;
    const n = clone(t);
    n.Resources[`${id}Copy`] = clone(res);
    yield ['standalone-duplicate', n];
    for (const gid of ['sg-12345678', { 'Fn::GetAtt': [Object.keys(t.Resources).find((k) => t.Resources[k].Type === SG_TYPE) ?? id, 'GroupId'] }]) {
      const m = clone(t);
      m.Resources[id].Properties.GroupId = gid;
      yield ['group-id', m];
    }
  }
}

/** 規則に焦点を当てたルール向けに、対象の値の格子を細かく。 */
function* specific(ruleId: string, t: any): Gen {
  const paths = rulePaths(t);
  const at = paths[0];
  if (!at) return;
  const r = ruleAt(t, at);
  const put = (kind: string, n: Rule): readonly [string, any] => [kind, withRule(t, at, n)];
  if (ruleId === 'pf-ec2-sg-port-range') {
    for (const proto of ['tcp', 'udp', '6', '17']) {
      for (const f of [-1, 0, 1, 65534, 65535, 65536, 100000]) for (const to of [-1, 0, 1, 65534, 65535, 65536]) yield put('port-grid', { ...r, IpProtocol: proto, FromPort: f, ToPort: to });
    }
  }
  if (ruleId === 'pf-ec2-sg-icmp-type-code') {
    for (const proto of ['icmp', 'icmpv6', '1', '58', 1, 58]) {
      for (const ty of [-2, -1, 0, 255, 256, 1000]) for (const c of [-2, -1, 0, 255, 256]) yield put('icmp-grid', { ...r, IpProtocol: proto, FromPort: ty, ToPort: c });
    }
  }
  if (ruleId === 'pf-ec2-sg-cidr-valid') {
    const more = ['255.255.255.255/32', '256.0.0.0/8', '1.2.3.4/0', '1.2.3.4/31', '1.2.3/32', '1.2.3.4.5/32', '1.2.3.4/32/1', '1.2.3.4 /32', '1.2.3.-4/32',
      '0x0a.0.0.0/8', '10.0.0.0/8 ', '10.00.0.0/16', '192.168.1.1/24', '10.0.0.0/1', '10.0.0.0/007'];
    for (const c of [...CIDRS, ...more]) yield put('cidr-grid', withSource(r, { CidrIp: c }));
    for (const c of CIDRS6) yield put('cidr6-grid', withSource(r, { CidrIpv6: c }));
  }
  if (ruleId === 'pf-ec2-sg-rule-description') {
    for (let c = 32; c < 127; c++) yield put('description-char', { ...r, Description: `a${String.fromCharCode(c)}b` });
    for (const n of [254, 255, 256, 300]) yield put('description-length', { ...r, Description: 'y'.repeat(n) });
  }
  if (ruleId === 'pf-ec2-sg-group-name' || ruleId === 'pf-ec2-sg-group-name-default') {
    for (const g of groupIds(t)) {
      for (const name of [...GROUP_NAMES, 'sg-badname', 'sg_x', 'sg.x', 'default ', ' default', 'defaults', 'default-x', 'sg-0123456789abcdef0']) {
        const n = clone(t); n.Resources[g].Properties.GroupName = name; yield ['group-name-grid', n];
      }
    }
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差。 */
export const KNOWN_GAPS: KnownGap[] = [
  {
    id: 'duplicate-rule-tolerated',
    why: 'the API rejects a rule the group already has (InvalidPermission.Duplicate) or a permission repeated in one call '
      + '("The same permission must not appear multiple times"), but CloudFormation creates the group anyway: it drops the repeat '
      + 'of an embedded rule and treats a standalone SecurityGroupIngress that repeats an embedded rule as already there',
    evidence: 'api 2026-12-10 us-east-1: AuthorizeSecurityGroupIngress with the same tcp 97/97 10.9.0.0/16 permission twice -> '
      + '"The same permission must not appear multiple times"; the same rule again in a second call, even with another Description -> '
      + 'InvalidPermission.Duplicate. bench 2026-12-10 us-east-1: AWS::EC2::SecurityGroup with SecurityGroupIngress [tcp 80/80 10.10.0.0/16, '
      + 'the same again] -> CREATE_COMPLETE; the group with that rule once plus an AWS::EC2::SecurityGroupIngress repeating it -> CREATE_COMPLETE',
    matches: (_input, emu) => emu.outcome === 'rejected'
      && (emu.errorCode === 'InvalidPermission.Duplicate' || /The same permission must not appear multiple times/.test(emu.errorMessage ?? '')),
  },
];

// ---------------------------------------------------------------- family

export const ec2SecurityGroup: ApiFamily = {
  name: 'ec2-securitygroup',
  resourceTypes: [SG_TYPE, IN_TYPE, EG_TYPE, VPC_TYPE, SUBNET_TYPE, PL_TYPE],
  selectRules: (ids) => ids.filter((id) => /^pf-ec2-sg-/.test(id)).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-ec2-sg-source-exclusive': 'the CloudFormation handler rejects a rule with two sources/destinations (or none, on the standalone types) before any API call; '
      + 'the EC2 API input can carry several sources in one IpPermission, so no EC2 call judges it',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const at of rulePaths(pass)) yield* gRuleValues(pass, at);
    for (const g of groupIds(pass)) yield* gGroupValues(pass, g);
    yield* gStandalone(pass);
    yield* specific(ruleId, pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const res = template?.Resources ?? {};
    for (const [id, r] of Object.entries<any>(res)) {
      if (r?.Type === IN_TYPE || r?.Type === EG_TYPE || r?.Type === SUBNET_TYPE || r?.Type === SG_TYPE || r?.Type === PL_TYPE) {
        const n = clone(template); delete n.Resources[id]; yield [`remove ${id}`, n];
      }
      if (r?.Type === SG_TYPE && isObj(r.Properties)) {
        for (const k of ['GroupName', 'Tags', 'SecurityGroupEgress', 'SecurityGroupIngress', 'VpcId']) {
          if (k in r.Properties) { const n = clone(template); delete n.Resources[id].Properties[k]; yield [`remove ${id}.${k}`, n]; }
        }
        for (const list of ['SecurityGroupIngress', 'SecurityGroupEgress']) {
          const l = r.Properties[list];
          if (Array.isArray(l) && l.length > 1) {
            for (let i = 0; i < l.length; i++) { const n = clone(template); n.Resources[id].Properties[list].splice(i, 1); yield [`remove ${id}.${list}[${i}]`, n]; }
          }
        }
      }
    }
    for (const at of rulePaths(template)) {
      const r = ruleAt(template, at);
      for (const k of Object.keys(r)) {
        if (k === 'IpProtocol') continue;
        const n = { ...r }; delete n[k];
        yield [`remove ${at.res}${at.list ? `.${at.list}[${at.index}]` : ''}.${k}`, withRule(template, at, n)];
      }
    }
  },
  focus: (template) => Object.fromEntries(Object.entries<any>(template?.Resources ?? {})
    .filter(([, r]) => [SG_TYPE, IN_TYPE, EG_TYPE].includes(r?.Type)).map(([id, r]) => [id, r.Properties])),
};
