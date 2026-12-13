/**
 * emulator-sweep の Network Firewall ファミリー（AWS::NetworkFirewall::RuleGroup / FirewallPolicy / TLSInspectionConfiguration）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの `AWS::EC2::PrefixList`（ルールグループの IPSetReferences が
 * 名指しする）をエミュレータの EC2 に `CreateManagedPrefixList` で作り、続けて `CreateTLSInspectionConfiguration` /
 * `CreateRuleGroup` / `CreateFirewallPolicy` を参照される側から順に送る（同じ種類の中は論理 ID 順）。
 * 読み戻しは `DescribeTLSInspectionConfiguration` / `DescribeRuleGroup` / `DescribeFirewallPolicy`（送った項目が同じ形で
 * 戻るか）。後片付けは逆順で、ポリシー、ルールグループ、TLS 設定、プレフィックスリストを消す。
 *
 * プロパティの名前と形は CloudFormation と API で同じ（PascalCase）。CloudFormation のレジストリスキーマ
 * （aws-networkfirewall-{rulegroup,firewallpolicy,tlsinspectionconfiguration}.json）と SDK のモデル
 * （client-network-firewall 3.1189.0）を 2026-12-13 に機械的に突き合わせ、読み取り専用の ARN / ID のほかに違いは無かった。
 * それで SDK のスキーマに沿って歩き、スキーマに無い項目は MapperError にする（黙って捨てない）。
 * 名前（RuleGroupName / FirewallPolicyName / TLSInspectionConfigurationName）は名前を判定するルールが無く、bench のテンプレートは
 * `AWS::StackId` から作るので、呼び出しごとの乱数の名前に替える（エミュレータは消した名前も覚えている）。
 * 参照: Ref / Fn::GetAtt（作ったリソースの ARN / ID はトークンにして呼び出し時に置き換える）/ Fn::Sub / Fn::Join。
 * bench の `{{resolve:ssm:/cdkpf/fixtures/acm/...}}` 証明書は、形だけ正しい ACM の ARN に替える。
 *
 * エミュレータ 1.0.1111 は `CreateTLSInspectionConfiguration` を実装していない（NotImplemented、2026-12-13 に実測）ので、
 * TLS 設定を含むテンプレートは `emulator-501` で inconclusive になる。`AWS::NetworkFirewall::ContainerAssociation` と
 * `AWS::ECS::Cluster` はファミリーに無い（MapperError）。
 * 変異は Network Firewall のリソースに 1 つずつ掛ける（プレフィックスリストは変えない）。RulesString は Suricata の
 * 1 行ごとに sid / gid / 動作 / キーワードを変える変異を足す。
 */
import { createHash, randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as ec2 from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as nfw from '@aws-sdk/client-network-firewall';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const RG = 'AWS::NetworkFirewall::RuleGroup';
export const FP = 'AWS::NetworkFirewall::FirewallPolicy';
export const TLS = 'AWS::NetworkFirewall::TLSInspectionConfiguration';
export const PL = 'AWS::EC2::PrefixList';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

type Kind = 'pl' | 'tls' | 'rg' | 'fp';
/** 作る順（参照される側が先）。 */
const KINDS: readonly Kind[] = ['pl', 'tls', 'rg', 'fp'];
const KIND_OF: Readonly<Record<string, Kind>> = { [PL]: 'pl', [TLS]: 'tls', [RG]: 'rg', [FP]: 'fp' };
const NFW_TYPES: readonly string[] = [RG, FP, TLS];
const NAME_FIELD: Readonly<Record<Exclude<Kind, 'pl'>, string>> = {
  tls: 'TLSInspectionConfigurationName', rg: 'RuleGroupName', fp: 'FirewallPolicyName',
};
/** Ref と Fn::GetAtt で返る値（作った後に分かる値の名前）。Ref は undefined のキー。 */
const ATTRS: Readonly<Record<Kind, readonly string[]>> = {
  pl: ['PrefixListId', 'Arn', 'OwnerId', 'Version'],
  tls: ['TLSInspectionConfigurationArn', 'TLSInspectionConfigurationId'],
  rg: ['RuleGroupArn', 'RuleGroupId'],
  fp: ['FirewallPolicyArn', 'FirewallPolicyId'],
};
/** Ref が返す属性（Network Firewall は ARN、プレフィックスリストは ID）。 */
const REF_ATTR: Readonly<Record<Kind, string>> = {
  pl: 'PrefixListId', tls: 'TLSInspectionConfigurationArn', rg: 'RuleGroupArn', fp: 'FirewallPolicyArn',
};
const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- tokens and intrinsics

/** 呼び出しのときにしか決まらない値はトークンにしておく（API 入力は決定的、call が置き換える）。 */
export const attToken = (id: string, attr: string) => `\${cdkpf:att:${id}.${attr}}`;
const TOKEN_RE = /\$\{cdkpf:att:([^.}]+)\.([^}]+)\}/g;
export const nameToken = (id: string) => `cdkpf-${id}-NAME`;

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

const ACM_FIXTURE_RE = /^\{\{resolve:ssm:\/cdkpf\/fixtures\/acm\/([A-Za-z0-9._-]+)\}\}$/;
/** bench の証明書の SSM 参照 -> 形だけ正しい ACM の ARN（名前から決定的に）。 */
export function acmStandIn(name: string): string {
  const h = createHash('sha1').update(name).digest('hex');
  return `arn:aws:acm:${REGION}:${EMULATOR_ACCOUNT}:certificate/${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (typeof v === 'string') {
    if (v.includes('{{resolve:')) {
      const m = ACM_FIXTURE_RE.exec(v);
      if (m) return acmStandIn(m[1]);
      throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
    }
    return v;
  }
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const ref = (id: string, attr?: string): string | undefined => {
    const k = KIND_OF[resources[id]?.Type];
    if (k === undefined) return undefined;
    const a = attr ?? REF_ATTR[k];
    return ATTRS[k].includes(a) ? attToken(id, a) : undefined;
  };
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? ref(v.Ref) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? ref(id, attr) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      const r = ref(id, attr);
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

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** map のキーは写さない（IPSets / PortSets / IPSetReferences のキーはユーザーの値）。 */
function mapValues(v: unknown, elem: any, where: string): Record<string, unknown> {
  if (!isObj(v)) throw new MapperError(`${where}: not a map`);
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, elem, `${where}.${k}`)]));
}

/** CloudFormation の値を SDK スキーマの型に写す（名前は同じ）。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) return mapValues(v, s & ~128, where);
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
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const i = names.indexOf(k);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[k] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) return mapValues(v, s[5], where);
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA: Readonly<Record<Exclude<Kind, 'pl'>, any>> = {
  tls: (nfw as any)['CreateTLSInspectionConfigurationRequest$'],
  rg: (nfw as any)['CreateRuleGroupRequest$'],
  fp: (nfw as any)['CreateFirewallPolicyRequest$'],
};
/** SDK にあって CloudFormation に無い項目（CloudFormation のテンプレートでは書けないので、書かれていたら MapperError）。 */
const API_ONLY: Readonly<Record<Exclude<Kind, 'pl'>, readonly string[]>> = {
  tls: ['EncryptionConfiguration'],
  rg: ['FirewallRuleGroup', 'IpsRuleGroup', 'Rules', 'DryRun', 'EncryptionConfiguration', 'SourceMetadata', 'AnalyzeRuleGroup'],
  fp: ['DryRun', 'EncryptionConfiguration'],
};

// ---------------------------------------------------------------- mapper

export interface ResourceCall { readonly logicalId: string; readonly kind: Kind; readonly input: Record<string, unknown> }

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

/** AWS::EC2::PrefixList -> CreateManagedPrefixList。 */
function mapPrefixList(p: Record<string, any>, where: string): Record<string, unknown> {
  only(p, ['PrefixListName', 'AddressFamily', 'MaxEntries', 'Entries', 'Tags'], where);
  const out: Record<string, unknown> = {};
  for (const k of ['PrefixListName', 'AddressFamily'] as const) {
    if (p[k] === undefined) continue;
    if (typeof p[k] !== 'string') throw new MapperError(`${where}.${k}: not a string`);
    out[k] = p[k];
  }
  if (p.MaxEntries !== undefined) out.MaxEntries = toShape(p.MaxEntries, 1, `${where}.MaxEntries`);
  if (p.Entries !== undefined) {
    if (!Array.isArray(p.Entries)) throw new MapperError(`${where}.Entries: not a list`);
    out.Entries = p.Entries.map((e: unknown, i: number) => {
      if (!isObj(e)) throw new MapperError(`${where}.Entries[${i}]: not an object`);
      only(e, ['Cidr', 'Description'], `${where}.Entries[${i}]`);
      return { ...e };
    });
  }
  if (p.Tags !== undefined) {
    if (!Array.isArray(p.Tags)) throw new MapperError(`${where}.Tags: not a list`);
    const tags = p.Tags.map((t: unknown, i: number) => {
      if (!isObj(t)) throw new MapperError(`${where}.Tags[${i}]: not an object`);
      only(t, ['Key', 'Value'], `${where}.Tags[${i}]`);
      return { ...t };
    });
    out.TagSpecifications = [{ ResourceType: 'prefix-list', Tags: tags }];
  }
  return out;
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p = props === undefined ? {} : props;
  const where = `${logicalId}.Properties`;
  if (!isObj(p)) throw new MapperError(`${where}: not an object`);
  if (kind === 'pl') return { logicalId, kind, input: mapPrefixList(resolveValue(p, resources, where) as Record<string, any>, where) };
  const bad = Object.keys(p).filter((k) => API_ONLY[kind].includes(k));
  if (bad.length) throw new MapperError(`unhandled fields in ${where}: ${bad.join(', ')}`);
  // 名前は呼び出しごとに替える（書かれている値は組み込み関数でも読まない）
  const { [NAME_FIELD[kind]]: _name, ...rest } = p;
  const input = toShape(resolveValue(rest, resources, where), SCHEMA[kind], where) as Record<string, unknown>;
  return { logicalId, kind, input: { [NAME_FIELD[kind]]: nameToken(logicalId), ...input } };
}

export function toApiInput(template: any): ResourceCall[] {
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
    calls.push(mapResource(String(r.Type), r.Properties, id, resources));
  }
  if (!calls.some((c) => c.kind !== 'pl')) throw new MapperError('no AWS::NetworkFirewall resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  return calls;
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, values: Record<string, Record<string, string>>, names: Record<string, string>): T {
  let s = JSON.stringify(v).replace(TOKEN_RE, (m, id: string, attr: string) => {
    const x = values[id]?.[attr];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  for (const [k, x] of Object.entries(names)) s = s.split(k).join(x);
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly nfw: nfw.NetworkFirewallClient; readonly ec2: ec2.EC2Client }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    const host = new URL(conn.endpoint).hostname;
    c = { nfw: new nfw.NetworkFirewallClient(cfg), ec2: new ec2.EC2Client(cfg) };
    localOnly(c.nfw, host);
    localOnly(c.ec2, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * 往復比較用の見え方（送る入力は変えない）。Describe は名前とトップの項目を `*Response` に、本体を同名のキーに返す。
 */
export function roundTripView(kind: Exclude<Kind, 'pl'>, input: Record<string, unknown>): Record<string, unknown> {
  const { [NAME_FIELD[kind]]: _n, ...rest } = input;
  const body = kind === 'rg' ? 'RuleGroup' : kind === 'fp' ? 'FirewallPolicy' : 'TLSInspectionConfiguration';
  const resp = kind === 'rg' ? 'RuleGroupResponse' : kind === 'fp' ? 'FirewallPolicyResponse' : 'TLSInspectionConfigurationResponse';
  const { [body]: b, ...top } = rest;
  return { ...(b === undefined ? {} : { [body]: b }), ...(Object.keys(top).length ? { [resp]: top } : {}) };
}

async function createNfw(c: nfw.NetworkFirewallClient, kind: Exclude<Kind, 'pl'>, input: Record<string, unknown>): Promise<{ arn: string; id: string }> {
  if (kind === 'rg') {
    const r = await c.send(new nfw.CreateRuleGroupCommand(input as any));
    return { arn: r.RuleGroupResponse!.RuleGroupArn!, id: r.RuleGroupResponse!.RuleGroupId! };
  }
  if (kind === 'fp') {
    const r = await c.send(new nfw.CreateFirewallPolicyCommand(input as any));
    return { arn: r.FirewallPolicyResponse!.FirewallPolicyArn!, id: r.FirewallPolicyResponse!.FirewallPolicyId! };
  }
  const r = await c.send(new nfw.CreateTLSInspectionConfigurationCommand(input as any));
  return { arn: r.TLSInspectionConfigurationResponse!.TLSInspectionConfigurationArn!, id: r.TLSInspectionConfigurationResponse!.TLSInspectionConfigurationId! };
}

async function describeNfw(c: nfw.NetworkFirewallClient, kind: Exclude<Kind, 'pl'>, arn: string): Promise<any> {
  if (kind === 'rg') return c.send(new nfw.DescribeRuleGroupCommand({ RuleGroupArn: arn }));
  if (kind === 'fp') return c.send(new nfw.DescribeFirewallPolicyCommand({ FirewallPolicyArn: arn }));
  return c.send(new nfw.DescribeTLSInspectionConfigurationCommand({ TLSInspectionConfigurationArn: arn }));
}

/** 消す。使用中（ポリシーがまだ消えきっていない）なら少し待ってやり直す。 */
async function removeNfw(c: nfw.NetworkFirewallClient, kind: Exclude<Kind, 'pl'>, arn: string): Promise<void> {
  for (let i = 0; i < 10; i++) {
    try {
      if (kind === 'rg') await c.send(new nfw.DeleteRuleGroupCommand({ RuleGroupArn: arn }));
      else if (kind === 'fp') await c.send(new nfw.DeleteFirewallPolicyCommand({ FirewallPolicyArn: arn }));
      else await c.send(new nfw.DeleteTLSInspectionConfigurationCommand({ TLSInspectionConfigurationArn: arn }));
      return;
    } catch (e) {
      const se = serviceError(e);
      if (se?.code === 'ResourceNotFoundException') return;
      if (se?.code !== 'InvalidOperationException' && se?.code !== 'ThrottlingException') throw e;
      await sleep(300);
    }
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let calls: ResourceCall[];
  try {
    calls = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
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
    if (se.status >= 500) return fail(stage, e);
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const hex = randomBytes(4).toString('hex');
  const values: Record<string, Record<string, string>> = {};
  const names: Record<string, string> = {};
  for (const r of calls) names[nameToken(r.logicalId)] = `cdkpf-${r.logicalId}-${hex}`;
  const created: { kind: Exclude<Kind, 'pl'>; logicalId: string; input: Record<string, unknown>; arn: string }[] = [];
  try {
    for (const r of calls) {
      let send: Record<string, unknown>;
      try {
        send = replaceTokens(r.input, values, names);
      } catch (e) {
        return fail('tokens', e);
      }
      if (r.kind === 'pl') {
        try {
          const out = await c.ec2.send(new ec2.CreateManagedPrefixListCommand({ ...send, PrefixListName: `cdkpf-${r.logicalId}-${hex}` } as any));
          const pl = out.PrefixList!;
          cleanup.push(() => c.ec2.send(new ec2.DeleteManagedPrefixListCommand({ PrefixListId: pl.PrefixListId! })));
          values[r.logicalId] = { PrefixListId: pl.PrefixListId!, Arn: pl.PrefixListArn!, OwnerId: pl.OwnerId ?? EMULATOR_ACCOUNT, Version: String(pl.Version ?? 1) };
        } catch (e) {
          return fail(`prefix list ${r.logicalId}`, e);
        }
        continue;
      }
      let made: { arn: string; id: string };
      try {
        made = await createNfw(c.nfw, r.kind, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      const kind = r.kind;
      cleanup.push(() => removeNfw(c.nfw, kind, made.arn));
      values[r.logicalId] = { [ATTRS[kind][0]]: made.arn, [ATTRS[kind][1]]: made.id };
      created.push({ kind, logicalId: r.logicalId, input: send, arn: made.arn });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      let got: any;
      try {
        got = await describeNfw(c.nfw, x.kind, x.arn);
      } catch (e) {
        return fail('get', e);
      }
      const { $metadata: _m, ...returned } = got;
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.kind, x.input)), canonicalJson(returned), `${x.logicalId}.`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするリソース（Network Firewall のリソース、論理 ID 順）。 */
export function targetsOf(template: any): string[] {
  const rs: Record<string, any> = template?.Resources ?? {};
  return Object.keys(rs).sort().filter((id) => NFW_TYPES.includes(rs[id]?.Type));
}

const propsAt = (template: any, id: string): Record<string, any> => {
  const p = template.Resources[id].Properties;
  return isObj(p) ? p : {};
};

function withProps(template: any, id: string, props: P): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type PathT = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));
/** 名前は呼び出しごとに替えるので変異させない。 */
const SKIP_KEYS = new Set(Object.values(NAME_FIELD));

function leaves(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 10 || intrinsic(v)) return [];
  if (depth === 1 && SKIP_KEYS.has(String(at[0]))) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 10) return [];
  if (depth === 1 && SKIP_KEYS.has(String(at[0]))) return [];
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

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  RuleOrder: ['DEFAULT_ACTION_ORDER', 'STRICT_ORDER', 'strict_order'],
  StreamExceptionPolicy: ['DROP', 'CONTINUE', 'REJECT', 'drop'],
  GeneratedRulesType: ['ALLOWLIST', 'DENYLIST', 'REJECTLIST', 'ALERTLIST', 'allowlist'],
  Direction: ['FORWARD', 'ANY', 'forward'],
  Protocol: ['IP', 'TCP', 'UDP', 'ICMP', 'HTTP', 'TLS', 'DNS', 'SSH', 'QUIC', 'tcp'],
  Keyword: ['sid', 'msg', 'flow', 'gid', 'priority', 'content', 'pcre', 'geoip'],
  Action: ['PASS', 'DROP', 'ALERT', 'REJECT', 'DROP_TO_ALERT', 'pass'],
  RevokedStatusAction: ['PASS', 'DROP', 'REJECT', 'pass'],
  UnknownStatusAction: ['PASS', 'DROP', 'REJECT', 'pass'],
};
/** 親のキーで決まる列挙（場所ごとに意味が違う）。 */
const LIST_ENUMS: Record<string, unknown[]> = {
  StatelessDefaultActions: ['aws:pass', 'aws:drop', 'aws:forward_to_sfe', 'aws:alert_strict', 'custom'],
  StatelessFragmentDefaultActions: ['aws:pass', 'aws:drop', 'aws:forward_to_sfe', 'aws:drop_strict', 'custom'],
  Actions: ['aws:pass', 'aws:drop', 'aws:forward_to_sfe', 'aws:alert_strict', 'custom'],
  StatefulDefaultActions: ['aws:drop_strict', 'aws:drop_established', 'aws:alert_strict', 'aws:alert_established', 'aws:drop_established_app_layer', 'aws:alert_established_app_layer', 'aws:pass'],
  TargetTypes: ['TLS_SNI', 'HTTP_HOST', 'tls_sni'],
  Flags: ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR', 'syn'],
  Masks: ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR', 'syn'],
};
const TOP_TYPE = ['STATELESS', 'STATEFUL', 'stateful'];

function numberSamples(key: string, v: number): number[] {
  const extra: Record<string, number[]> = {
    Capacity: [30000, 30001, 1, 0],
    Priority: [0, 1, 65535, 65536, 30000],
    FromPort: [0, 65535, 65536, -1],
    ToPort: [0, 65535, 65536, -1],
    Protocols: [0, 6, 17, 255, 256],
    TcpIdleTimeoutSeconds: [59, 60, 6000, 6001],
  };
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, ...(extra[key] ?? [])])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    const inList = typeof at[at.length - 1] === 'number';
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number') for (const n of numberSamples(key, v)) yield ['number', setAt(base, at, n)];
    const enums = at.length === 1 && key === 'Type' ? TOP_TYPE : inList ? LIST_ENUMS[key] : ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && key === 'AddressDefinition') {
      for (const a of ['0.0.0.0/0', '10.0.0.0/33', '10.0.0.1/16', '::/0', 'abc', '']) if (a !== v) yield ['address', setAt(base, at, a)];
    }
    if (typeof v === 'string' && key === 'RulesString') for (const s of suricataVariants(v)) yield ['suricata', setAt(base, at, s)];
    if (typeof v === 'string' && v !== '' && !enums && key !== 'RulesString' && key !== 'AddressDefinition') yield ['empty-string', setAt(base, at, '')];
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

/** Suricata のルール文字列を 1 か所ずつ変える（行ごと）。 */
export function suricataVariants(s: string): string[] {
  const lines = s.split('\n');
  const out = new Set<string>();
  const put = (i: number, line: string | undefined) => {
    const l = [...lines];
    if (line === undefined) l.splice(i, 1); else l[i] = line;
    out.add(l.join('\n'));
  };
  for (const [i, line] of lines.entries()) {
    if (!/\(.*\)\s*$/.test(line)) continue;
    put(i, line.replace(/\s*sid:\s*\d+;/, ''));
    put(i, line.replace(/sid:\s*\d+;/, 'sid:0;'));
    put(i, line.replace(/sid:\s*\d+;/, 'sid:4294967296;'));
    put(i, line.replace(/\)\s*$/, ' gid:1;)'));
    put(i, line.replace(/\)\s*$/, ' priority:1;)'));
    put(i, line.replace(/\)\s*$/, ' rev:1;)'));
    put(i, line.replace(/\)\s*$/, ' flow:to_server;)'));
    put(i, line.replace(/\)\s*$/, ' pcre:"/a/";)'));
    put(i, line.replace(/\)\s*$/, ' content:"a"; pcre:"/a/";)'));
    put(i, line.replace(/\)\s*$/, ' geoip:dst,ZZ;)'));
    put(i, line.replace(/\)\s*$/, ' geoip:dst,US;)'));
    put(i, line.replace(/\)\s*$/, ' dataset:isset,a;)'));
    put(i, line.replace(/\)\s*$/, ' lua:a.lua;)'));
    put(i, line.replace(/\)\s*$/, ' filestore;)'));
    put(i, line.replace(/\)\s*$/, ` msg:"${'a'.repeat(9000)}";)`));
    put(i, line.replace(/\$[A-Z_]+/, '$CDKPF_UNDEFINED'));
    put(i, line.replace(/@[A-Za-z0-9_]+/, '@cdkpf_undefined'));
    for (const act of ['pass', 'drop', 'alert', 'reject', 'rejectsrc', 'rejectboth', 'block']) {
      const m = /^(\s*)(\w+)(\s)/.exec(line);
      if (m && m[2] !== act) put(i, `${m[1]}${act}${line.slice(m[1].length + m[2].length)}`);
    }
    for (const proto of ['tcp', 'udp', 'ip', 'icmp', 'http', 'tls', 'dns']) {
      const m = /^(\s*\w+\s+)(\w+)(\s)/.exec(line);
      if (m && m[2] !== proto) put(i, `${m[1]}${proto}${line.slice(m[1].length + m[2].length)}`);
    }
    // 同じ行を複製（sid の重複）と、sid だけ変えた複製
    out.add([...lines, line].join('\n'));
    out.add([...lines, line.replace(/sid:\s*\d+;/, 'sid:999999;')].join('\n'));
    if (lines.length > 1) put(i, undefined);
  }
  out.add('');
  out.add('pass tcp any any -> any any (msg:"a";)');
  out.add('pass tcp any any -> any any (msg:"a"; sid:1; gid:1;)');
  out.delete(s);
  return [...out];
}

/** 足す変異（テンプレートが書いていない、制約に関わる項目）。 */
const ADDITIONS: Record<string, [string, unknown][]> = {
  [RG]: [
    ['Description', 'd'.repeat(513)],
    ['Tags', [{ Key: 'k', Value: 'v' }]],
    ['Tags', [{ Key: 'aws:x', Value: 'v' }]],
    ['SummaryConfiguration', { RuleOptions: ['SID', 'MSG', 'METADATA'] }],
  ],
  [FP]: [
    ['Description', 'd'.repeat(513)],
    ['Tags', [{ Key: 'k', Value: 'v' }]],
  ],
  [TLS]: [
    ['Description', 'd'.repeat(513)],
  ],
};

const BODY_ADDITIONS: Record<string, [PathT, unknown][]> = {
  [RG]: [
    [['RuleGroup', 'StatefulRuleOptions'], { RuleOrder: 'STRICT_ORDER' }],
    [['RuleGroup', 'StatefulRuleOptions'], { RuleOrder: 'DEFAULT_ACTION_ORDER' }],
    [['RuleGroup', 'RuleVariables'], { IPSets: { HOME_NET: { Definition: ['10.0.0.0/16'] } }, PortSets: { HTTP_PORTS: { Definition: ['80'] } } }],
    [['RuleGroup', 'RuleVariables'], { IPSets: { 'bad-name': { Definition: ['10.0.0.0/16'] } } }],
    [['RuleGroup', 'ReferenceSets'], { IPSetReferences: { ref0: { ReferenceArn: `arn:aws:ec2:${REGION}:${EMULATOR_ACCOUNT}:prefix-list/pl-0123456789abcdef0` } } }],
  ],
  [FP]: [
    [['FirewallPolicy', 'StatefulEngineOptions'], { RuleOrder: 'STRICT_ORDER' }],
    [['FirewallPolicy', 'StatefulEngineOptions'], { RuleOrder: 'DEFAULT_ACTION_ORDER' }],
    [['FirewallPolicy', 'StatefulEngineOptions'], { StreamExceptionPolicy: 'REJECT', FlowTimeouts: { TcpIdleTimeoutSeconds: 350 } }],
    [['FirewallPolicy', 'StatefulDefaultActions'], ['aws:drop_strict']],
    [['FirewallPolicy', 'StatefulDefaultActions'], ['aws:drop_strict', 'aws:drop_established']],
    [['FirewallPolicy', 'StatefulDefaultActions'], ['aws:alert_strict']],
    [['FirewallPolicy', 'PolicyVariables'], { RuleVariables: { HOME_NET: { Definition: ['10.0.0.0/16'] } } }],
    [['FirewallPolicy', 'PolicyVariables'], { RuleVariables: { OTHER_NET: { Definition: ['10.0.0.0/16'] } } }],
    [['FirewallPolicy', 'EnableTLSSessionHolding'], true],
    [['FirewallPolicy', 'StatelessCustomActions'], [{ ActionName: 'm', ActionDefinition: { PublishMetricAction: { Dimensions: [{ Value: 'v' }] } } }]],
  ],
  [TLS]: [],
};

function* gAdditions(type: string, base: P): Gen {
  for (const [k, v] of ADDITIONS[type] ?? []) if (JSON.stringify(base[k]) !== JSON.stringify(v)) yield ['addition', { ...clone(base), [k]: clone(v) }];
  for (const [at, v] of BODY_ADDITIONS[type] ?? []) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['addition', setAt(base, at, v)];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const networkfirewall: ApiFamily = {
  name: 'networkfirewall',
  resourceTypes: [RG, FP, TLS],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-networkfirewall-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-networkfirewall-container-association-cluster-region':
      'AWS::NetworkFirewall::ContainerAssociation names an ECS cluster in another Region; the family maps rule groups, policies and TLS inspection configurations only',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const id of targetsOf(pass)) {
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
    if (!ids.length) return 'no AWS::NetworkFirewall resource';
    return Object.fromEntries(ids.map((id) => [id, propsAt(template, id)]));
  },
};
