/**
 * emulator-sweep の AWS Directory Service ファミリー（AWS::DirectoryService::MicrosoftAD / SimpleAD）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのディレクトリを論理 ID 順に API（@aws-sdk/client-directory-service）
 * で作る:
 *   AWS::DirectoryService::MicrosoftAD -> CreateMicrosoftAD
 *   AWS::DirectoryService::SimpleAD    -> CreateDirectory（Tags は作成の入力に入れる）
 * 作ったら Requested / Creating を抜けるまで DescribeDirectories で待つ（CloudFormation のハンドラーも Active まで待つ。
 * Active 以外で止まれば作成失敗なので拒否と数える）。そのあと CloudFormation のハンドラーと同じ順に
 *   CreateAlias: true -> CreateAlias（エイリアスは CloudFormation が生成する。ここでは `cdkpf-<乱数>` を送る）
 *   EnableSso: true   -> EnableSso
 * を呼び、拒否はそのまま拒否と数える（EnableSso の「An alias is required before enabling SSO.」はここで出る）。
 * 受理されたら DescribeDirectories（と SimpleAD の Tags は ListTagsForResource）で往復を確かめ、DeleteDirectory して
 * 消えるまで待ち、サブネットと VPC を消す。
 *
 * CloudFormation のレジストリスキーマ（aws-directoryservice-microsoftad.json / -simplead.json）と SDK のモデル
 * （client-directory-service 3.1193.0 の CreateMicrosoftADRequest$ / CreateDirectoryRequest$）を 2026-12-17 に突き合わせた。
 *   - MicrosoftAD: Name / Password / ShortName / Edition / VpcSettings は同名で写す。CreateAlias / EnableSso は作成の入力に
 *     無く、上の後続の呼び出しになる。スキーマに Description と Tags は無い（API にはある）。
 *   - SimpleAD: Name / Password / ShortName / Description / Size / VpcSettings / Tags は同名。CreateAlias / EnableSso は同上。
 *   - 読み取り専用（Alias、DirectoryId、DnsIpAddresses）とスキーマに無い項目は MapperError。NetworkType は API にしか無い。
 *   - 真偽値は "true" / "false" の文字列も受ける（CloudFormation と同じ）。
 *
 * テンプレートのほかのリソース:
 *   AWS::EC2::VPC / Subnet -> エミュレータの EC2 に本当に作る（VPC の InstanceTenancy も送る）
 *   それ以外と Condition 付きのリソースは MapperError。
 *
 * 名前: ディレクトリの Name はアカウントで一意でなくてよい（AWS もエミュレータも同じ名前の 2 つ目を受ける）ので替えない。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateAliasCommand, CreateDirectoryCommand, CreateMicrosoftADCommand, DeleteDirectoryCommand, DescribeDirectoriesCommand, DirectoryServiceClient,
  EnableSsoCommand, ListTagsForResourceCommand,
} from '@aws-sdk/client-directory-service';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateSubnetCommand, CreateVpcCommand, DeleteSubnetCommand, DeleteVpcCommand, EC2Client } from '@aws-sdk/client-ec2';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';

// ---------------------------------------------------------------- constants

export const MSAD = 'AWS::DirectoryService::MicrosoftAD';
export const SIMPLEAD = 'AWS::DirectoryService::SimpleAD';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const REGION = 'us-east-1';
const EMULATOR_ACCOUNT = '000000000000';
const AZS = ['us-east-1a', 'us-east-1b', 'us-east-1c', 'us-east-1d', 'us-east-1e', 'us-east-1f'];

export type Kind = 'msad' | 'simplead';
export const KIND_OF: Readonly<Record<string, Kind>> = { [MSAD]: 'msad', [SIMPLEAD]: 'simplead' };

/** CloudFormation の書ける項目のうち、作成の入力に同名で写すもの。 */
const CREATE_FIELDS: Readonly<Record<Kind, readonly string[]>> = {
  msad: ['Name', 'Password', 'ShortName', 'Edition', 'VpcSettings'],
  simplead: ['Name', 'Password', 'ShortName', 'Description', 'Size', 'VpcSettings', 'Tags'],
};
/** 作成のあとの呼び出しになる項目。 */
const FOLLOW_UP_FIELDS = ['CreateAlias', 'EnableSso'];

/** 呼び出しのときに本物の値に替えるトークン（API 入力の重複排除・JSONL にはトークンのまま残る）。 */
export const refToken = (id: string) => `\${cdkpf:ref:${id}}`;
const TOKEN_RE = /\$\{cdkpf:ref:([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

function realRef(type: string, id: string, attr?: string): string | undefined {
  if (type === VPC) return attr === undefined || attr === 'VpcId' ? refToken(id) : undefined;
  if (type === SUBNET) return attr === undefined || attr === 'SubnetId' ? refToken(id) : undefined;
  return undefined;
}

/** 値の中の組み込み関数を解決する（擬似パラメータ、GetAZs / Select、VPC とサブネットのトークン）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const ref = (id: string, attr?: string): string | undefined => {
    const t = resources[id]?.Type;
    return typeof t === 'string' ? realRef(t, id, attr) : undefined;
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
  if (keys.length === 1 && keys[0] === 'Fn::GetAZs') {
    const r = v['Fn::GetAZs'];
    if (r === '' || r === REGION || (isObj(r) && r.Ref === 'AWS::Region')) return [...AZS];
    throw new MapperError(`${where}: Fn::GetAZs of another Region`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Select') {
    const s = v['Fn::Select'];
    if (!Array.isArray(s) || s.length !== 2) throw new MapperError(`${where}: malformed Fn::Select`);
    const i = Number(resolveValue(s[0], resources, `${where}.Fn::Select[0]`));
    const list = resolveValue(s[1], resources, `${where}.Fn::Select[1]`);
    if (!Array.isArray(list) || !Number.isInteger(i) || i < 0 || i >= list.length) throw new MapperError(`${where}: Fn::Select out of range`);
    return list[i];
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- mapper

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

export interface DirectoryCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** CreateMicrosoftAD / CreateDirectory の入力。 */
  readonly input: Record<string, unknown>;
  /** 作成のあとに呼ぶもの（CloudFormation のハンドラーの順）。 */
  readonly createAlias: boolean;
  readonly enableSso: boolean;
}

export interface Prereq { readonly logicalId: string; readonly type: string; readonly input: Record<string, unknown> }

export interface DirectoryApiInput {
  /** エミュレータの EC2 に先に作るもの（VPC、サブネットの順）。 */
  readonly prereqs: Prereq[];
  readonly calls: DirectoryCall[];
}

export function mapDirectory(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): DirectoryCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const raw = props === undefined ? {} : props;
  if (!isObj(raw)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const unknown = Object.keys(raw).filter((k) => !CREATE_FIELDS[kind].includes(k) && !FOLLOW_UP_FIELDS.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  const p = resolveValue(raw, resources, where) as Record<string, any>;
  const input: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    const at = `${where}.${k}`;
    if (FOLLOW_UP_FIELDS.includes(k)) continue;
    if (k === 'VpcSettings') {
      if (!isObj(v)) throw new MapperError(`${at}: not an object`);
      const extra = Object.keys(v).filter((x) => x !== 'VpcId' && x !== 'SubnetIds');
      if (extra.length) throw new MapperError(`unhandled fields in ${at}: ${extra.sort().join(', ')}`);
      const vs: Record<string, unknown> = {};
      if (v.VpcId !== undefined) vs.VpcId = str(v.VpcId, `${at}.VpcId`);
      if (v.SubnetIds !== undefined) {
        if (!Array.isArray(v.SubnetIds)) throw new MapperError(`${at}.SubnetIds: not a list`);
        vs.SubnetIds = v.SubnetIds.map((x: unknown, i: number) => str(x, `${at}.SubnetIds[${i}]`));
      }
      input.VpcSettings = vs;
    } else if (k === 'Tags') {
      if (!Array.isArray(v)) throw new MapperError(`${at}: not a list`);
      input.Tags = v.map((t, i) => {
        if (!isObj(t) || Object.keys(t).some((x) => x !== 'Key' && x !== 'Value')) throw new MapperError(`${at}[${i}]: not a {Key, Value} tag`);
        return { Key: str(t.Key, `${at}[${i}].Key`), Value: str(t.Value ?? '', `${at}[${i}].Value`) };
      });
    } else {
      input[k] = str(v, at);
    }
  }
  return {
    logicalId,
    kind,
    input,
    createAlias: p.CreateAlias === undefined ? false : bool(p.CreateAlias, `${where}.CreateAlias`),
    enableSso: p.EnableSso === undefined ? false : bool(p.EnableSso, `${where}.EnableSso`),
  };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];
/** 前提として作るリソースが受け付ける項目（それ以外は MapperError。Tags と DNS の設定は送らない）。 */
const PREREQ_FIELDS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['CidrBlock', 'InstanceTenancy', 'Tags', 'EnableDnsHostnames', 'EnableDnsSupport'],
  [SUBNET]: ['VpcId', 'CidrBlock', 'AvailabilityZone', 'Tags'],
};
const PREREQ_ORDER = [VPC, SUBNET];

function mapPrereq(type: string, props: unknown, logicalId: string, resources: Record<string, any>): Prereq {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const unknown = Object.keys(p).filter((k) => !PREREQ_FIELDS[type].includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${logicalId}.Properties: ${unknown.sort().join(', ')}`);
  const r = resolveValue(p, resources, `${logicalId}.Properties`) as Record<string, any>;
  const { Tags: _t, EnableDnsHostnames: _h, EnableDnsSupport: _s, ...input } = r;
  return { logicalId, type, input };
}

export function toApiInput(template: any): DirectoryApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const calls: DirectoryCall[] = [];
  const prereqs: Prereq[] = [];
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const type = String(r.Type);
    if (PREREQ_FIELDS[type]) { prereqs.push(mapPrereq(type, r.Properties, id, resources)); continue; }
    calls.push(mapDirectory(type, r.Properties, id, resources));
  }
  if (!calls.length) throw new MapperError('no AWS::DirectoryService resource');
  prereqs.sort((a, b) => PREREQ_ORDER.indexOf(a.type) - PREREQ_ORDER.indexOf(b.type) || a.logicalId.localeCompare(b.logicalId));
  return { prereqs, calls };
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, refs: Record<string, string>): T {
  const walk = (x: unknown): unknown => {
    if (Array.isArray(x)) return x.map(walk);
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
    if (typeof x !== 'string') return x;
    return x.replace(TOKEN_RE, (m, id: string) => {
      const r = refs[id];
      if (r === undefined) throw new MapperError(`unresolved ${m}`);
      return r;
    });
  };
  return walk(v) as T;
}

// ---------------------------------------------------------------- round trip

/** 送った入力のうち、DescribeDirectories が違う値で返した（または返さなかった）項目。 */
export function roundTrip(call: { input: Record<string, unknown>; createAlias: boolean; enableSso: boolean }, got: any, tags: any[] | undefined, alias: string | undefined, at = ''): string[] {
  const out: string[] = [];
  const c = (x: unknown) => JSON.stringify(canonicalJson(x));
  const cmp = (k: string, sent: unknown, g: unknown, caseless = false) => {
    if (g === undefined) { out.push(`${at}${k}: missing in DescribeDirectories response`); return; }
    const same = caseless && typeof sent === 'string' && typeof g === 'string' ? sent.toLowerCase() === g.toLowerCase() : c(sent) === c(g);
    if (!same) out.push(`${at}${k}: submitted ${JSON.stringify(sent)} != returned ${JSON.stringify(g)}`);
  };
  const i = call.input;
  for (const k of ['Name', 'Edition', 'Size', 'Description']) if (i[k] !== undefined) cmp(k, i[k], got?.[k]);
  if (i.ShortName !== undefined) cmp('ShortName', i.ShortName, got?.ShortName, true);
  const vs = i.VpcSettings as Record<string, any> | undefined;
  if (vs?.VpcId !== undefined) cmp('VpcSettings.VpcId', vs.VpcId, got?.VpcSettings?.VpcId);
  if (Array.isArray(vs?.SubnetIds)) {
    const g = got?.VpcSettings?.SubnetIds;
    cmp('VpcSettings.SubnetIds', [...vs!.SubnetIds].sort(), Array.isArray(g) ? [...g].sort() : g);
  }
  if (call.createAlias) cmp('Alias', alias, got?.Alias);
  if (call.enableSso) cmp('SsoEnabled', true, got?.SsoEnabled);
  if (Array.isArray(i.Tags)) {
    for (const t of i.Tags as { Key: string; Value: string }[]) {
      const g = tags?.find((x) => x.Key === t.Key)?.Value;
      if (g !== t.Value) out.push(`${at}Tags.${t.Key}: submitted ${JSON.stringify(t.Value)} != returned ${JSON.stringify(g)}`);
    }
  }
  return out;
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, { ds: DirectoryServiceClient; ec2: EC2Client }>();
function clients(conn: EmulatorConnection) {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { ds: new DirectoryServiceClient(clientConfig(conn)), ec2: new EC2Client(clientConfig(conn)) };
    localOnly(c.ds, host);
    localOnly(c.ec2, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const notFound = (e: any) => /EntityDoesNotExist|NotFound/.test(String(e?.name ?? e?.Code ?? ''));
const TRANSITIONAL = new Set(['Requested', 'Creating', 'Updating', 'Restoring']);

async function describeOne(ds: DirectoryServiceClient, id: string): Promise<any> {
  return (await ds.send(new DescribeDirectoriesCommand({ DirectoryIds: [id] }))).DirectoryDescriptions?.[0];
}

async function settle(ds: DirectoryServiceClient, id: string): Promise<{ stage?: string; reason?: string }> {
  for (let i = 0; i < 300; i++) {
    const got = await describeOne(ds, id);
    const stage = got?.Stage;
    if (stage === undefined || !TRANSITIONAL.has(stage)) return { stage, reason: got?.StageReason };
    await sleep(200);
  }
  return { stage: 'Creating' };
}

/** 消して、消えるまで待つ（消えるまでサブネットと VPC を消せない）。 */
async function remove(ds: DirectoryServiceClient, id: string): Promise<void> {
  await settle(ds, id).catch(() => undefined);
  for (let i = 0; ; i++) {
    try {
      await ds.send(new DeleteDirectoryCommand({ DirectoryId: id }));
      break;
    } catch (e) {
      if (notFound(e)) return;
      if (i >= 50) throw e;
      await sleep(200);
    }
  }
  for (let i = 0; i < 300; i++) {
    try {
      // 消したディレクトリは DirectoryIds で引くとしばらく Stage Deleted で返る（エミュレータ 1.0.1111）
      const got = await describeOne(ds, id);
      if (got === undefined || got.Stage === 'Deleted') return;
    } catch (e) {
      if (notFound(e)) return;
    }
    await sleep(200);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: DirectoryApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { ds, ec2 } = clients(conn);
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/LimitExceeded|QuotaExceeded|this emulator holds at most/.test(`${se.code} ${se.message}`)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    if (/EntityAlreadyExists/.test(se.code) && /alias/i.test(stage)) return fail(`${stage} (alias taken)`, e);
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const refs: Record<string, string> = {};
  try {
    for (const p of input.prereqs) {
      let send: Record<string, any>;
      try { send = replaceTokens(p.input, refs); } catch (e) { return fail('tokens', e); }
      try {
        if (p.type === VPC) {
          const id = String((await ec2.send(new CreateVpcCommand({ CidrBlock: send.CidrBlock, InstanceTenancy: send.InstanceTenancy }))).Vpc?.VpcId);
          cleanup.push(() => ec2.send(new DeleteVpcCommand({ VpcId: id })));
          refs[p.logicalId] = id;
        } else {
          const id = String((await ec2.send(new CreateSubnetCommand({ VpcId: send.VpcId, CidrBlock: send.CidrBlock, AvailabilityZone: send.AvailabilityZone }))).Subnet?.SubnetId);
          cleanup.push(() => ec2.send(new DeleteSubnetCommand({ SubnetId: id })));
          refs[p.logicalId] = id;
        }
      } catch (e) {
        return fail(`prereq ${p.type} ${p.logicalId}`, e);
      }
    }
    const created: { call: DirectoryCall; id: string; send: Record<string, unknown>; alias?: string }[] = [];
    for (const r of input.calls) {
      let send: Record<string, unknown>;
      try { send = replaceTokens(r.input, refs); } catch (e) { return fail('tokens', e); }
      let id: string;
      try {
        const out = r.kind === 'msad'
          ? await ds.send(new CreateMicrosoftADCommand(send as any))
          : await ds.send(new CreateDirectoryCommand(send as any));
        id = String(out.DirectoryId);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      cleanup.push(() => remove(ds, id));
      let s: { stage?: string; reason?: string };
      try {
        s = await settle(ds, id);
      } catch (e) {
        return fail('describe', e);
      }
      if (s.stage !== 'Active') {
        if (s.stage === 'Creating' || s.stage === 'Requested') return { outcome: 'inconclusive', stage: 'settle', errorCode: String(s.stage), errorMessage: 'still creating after 60 s' };
        return { outcome: 'rejected', errorCode: `stage:${s.stage}`, errorMessage: String(s.reason ?? s.stage) };
      }
      let alias: string | undefined;
      if (r.createAlias) {
        alias = `cdkpf-${randomBytes(6).toString('hex')}`;
        try {
          await ds.send(new CreateAliasCommand({ DirectoryId: id, Alias: alias }));
        } catch (e) {
          return reject(e, `create alias ${r.logicalId}`);
        }
      }
      if (r.enableSso) {
        try {
          await ds.send(new EnableSsoCommand({ DirectoryId: id }));
        } catch (e) {
          return reject(e, `enable sso ${r.logicalId}`);
        }
      }
      created.push({ call: r, id, send, alias });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        const got = await describeOne(ds, x.id);
        const tags = Array.isArray(x.send.Tags) ? (await ds.send(new ListTagsForResourceCommand({ ResourceId: x.id }))).Tags : undefined;
        mismatches.push(...roundTrip({ ...x.call, input: x.send }, got, tags, x.alias, `${x.call.logicalId}.`));
      } catch (e) {
        return fail('get', e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

const dirIds = (template: any): string[] => Object.keys(template?.Resources ?? {}).sort().filter((id) => KIND_OF[template.Resources[id]?.Type] !== undefined);

/** 変異の対象: pass と fail でプロパティが違う最初のディレクトリ、無ければ論理 ID 順で最初のディレクトリ。 */
export function targetOf(pass: any, fail?: any): string {
  const ids = dirIds(pass);
  if (!ids.length) throw new MapperError('no AWS::DirectoryService resource');
  if (fail) {
    const diff = ids.find((id) => fail.Resources?.[id]?.Type === pass.Resources[id].Type
      && JSON.stringify(fail.Resources[id].Properties ?? {}) !== JSON.stringify(pass.Resources[id].Properties ?? {}));
    if (diff) return diff;
  }
  return ids[0];
}

const propsOf = (template: any, id: string): Record<string, any> => {
  const p = template.Resources?.[id]?.Properties;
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

function leaves(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 6 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 6) return [];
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
  for (let i = 0; i < at.length - 1; i++) o = o[at[i]];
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

const ENUMS: Record<string, unknown[]> = {
  Edition: ['Standard', 'Enterprise', 'standard', 'ENTERPRISE', 'Hybrid'],
  Size: ['Small', 'Large', 'small', 'Medium'],
  CreateAlias: [true, false, 'true', 'false'],
  EnableSso: [true, false, 'true', 'false'],
};

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
  }
}

function* gDuplicates(base: P): Gen {
  for (const [at, v] of nodes(base)) if (Array.isArray(v) && v.length) yield ['duplication', setAt(base, at, [...v, v[0]])];
}

function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

/** ドメイン名: ラベルの数・長さ・文字種・予約語の両側。 */
const DOMAIN_NAMES = ['corp', 'corp.local', 'a.b', 'corp.example.com', `${'a'.repeat(63)}.com`, `${'a'.repeat(64)}.com`, `${'a'.repeat(60)}.${'b'.repeat(60)}.${'c'.repeat(60)}.${'d'.repeat(60)}.com`,
  'corp-1.example.com', '-corp.example.com', 'corp-.example.com', 'corp_x.example.com', '1corp.example.com', 'corp..example.com', 'corp.example.com.', 'corp.123',
  'CORP.EXAMPLE.COM', 'aws.example.com', 'corp.aws', 'corp.example.local'];
const SHORT_NAMES = ['A', 'a'.repeat(15), 'a'.repeat(16), 'CORP-1', 'CORP_1', '1CORP', 'CORP X', 'CORP!', 'CORP@', 'CORP\\X', 'CORP/X', 'CORP:X', 'CORP*', 'CORP?', 'CORP"', 'CORP<',
  'CORP|', '.CORP', 'CORP.', '-CORP', '12345', 'corp', 'テスト'];
const PASSWORDS = ['Passw0rd', 'Passw0r', 'Passw0rd#'.padEnd(64, 'x'), 'Passw0rd#'.padEnd(65, 'x'), 'password', 'PASSWORD1', 'password1', 'password#', 'Password', 'Pass word1',
  'Pässw0rd#', 'xADMINx#2026', 'xAdministrator#1', 'Corp#2026x', 'corp#2026X', 'cdkpfverify#1A', 'Passw0rd\'', 'Passw0rd"', 'Passw0rd\\'];
const DESCRIPTIONS = ['a'.repeat(128), 'a'.repeat(129), 'a<b', 'テスト', ' '];

function* gNames(base: P): Gen {
  if ('Name' in base && !intrinsic(base.Name)) for (const n of DOMAIN_NAMES) if (n !== base.Name) yield ['domain-name', { ...clone(base), Name: n }];
  for (const n of SHORT_NAMES) if (n !== base.ShortName) yield ['short-name', { ...clone(base), ShortName: n }];
  if ('Password' in base && !intrinsic(base.Password)) for (const n of PASSWORDS) yield ['password', { ...clone(base), Password: n }];
  if ('Description' in base) for (const n of DESCRIPTIONS) yield ['description', { ...clone(base), Description: n }];
}

/** 項目を足す（pass に無いものを、よくある値で）。 */
const ADDITIONS: Readonly<Record<Kind, Readonly<Record<string, unknown>>>> = {
  msad: { Edition: 'Enterprise', ShortName: 'CORP', CreateAlias: true, EnableSso: true },
  simplead: { Description: 'cdkpf', ShortName: 'CORP', CreateAlias: true, EnableSso: true, Tags: [{ Key: 'k', Value: 'v' }] },
};

function* gAdditions(kind: Kind, base: P): Gen {
  for (const [k, v] of Object.entries(ADDITIONS[kind])) if (!(k in base)) yield ['added', { ...clone(base), [k]: clone(v) }];
  if (!('CreateAlias' in base) && !('EnableSso' in base)) yield ['added', { ...clone(base), CreateAlias: true, EnableSso: true }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames];

// ---------------------------------------------------------------- family

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

export const directoryservice: ApiFamily = {
  name: 'directoryservice',
  resourceTypes: [MSAD, SIMPLEAD],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-ds-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail): Iterable<Mutant> {
    void ruleId;
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const id = targetOf(pass, fail);
    const kind = KIND_OF[pass.Resources[id].Type];
    const base = clone(propsOf(pass, id));
    if (fail.Resources?.[id]?.Type === pass.Resources[id].Type) for (const [k, p] of gFromFail(base, propsOf(fail, id))) yield [k, withProps(pass, id, p)];
    for (const g of GENERIC) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
    for (const [k, p] of gAdditions(kind, base)) yield [k, withProps(pass, id, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of dirIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(dirIds(template).map((id) => [id, propsOf(template, id)])),
};
