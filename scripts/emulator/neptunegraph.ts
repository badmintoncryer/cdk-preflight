/**
 * emulator-sweep の Amazon Neptune Analytics ファミリー（AWS::NeptuneGraph::Graph / AWS::NeptuneGraph::PrivateGraphEndpoint）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの VPC / サブネット / セキュリティグループをエミュレータの EC2 に作り
 * （エミュレータの CreatePrivateGraphEndpoint は VPC を引く。無い VPC は「was not found in this account」、2026-12-18 に実測）、
 * グラフを論理 ID 順に CreateGraph で作って CREATING を抜けるまで GetGraph で待ち（CloudFormation のハンドラーも待つ。
 * AVAILABLE 以外で止まれば作成失敗なので拒否と数える）、プライベートエンドポイントを CreatePrivateGraphEndpoint で作って
 * GetPrivateGraphEndpoint で同じく待つ。受理されたら Get と ListTagsForResource で往復を確かめ、エンドポイント、グラフ
 * （DeletionProtection を外してから skipSnapshot で）、EC2 の順に消して、消えるまで待つ。
 *
 * CloudFormation のレジストリスキーマ（aws-neptunegraph-graph.json / aws-neptunegraph-privategraphendpoint.json）と SDK のモデル
 * （@aws-sdk/client-neptune-graph の CreateGraphInput / CreatePrivateGraphEndpointInput）を 2026-12-18 に突き合わせた。
 * 名前は頭文字の大文字小文字だけが違い、違うのは 3 つ: VectorSearchConfiguration.VectorSearchDimension -> vectorSearchConfiguration.dimension、
 * SecurityGroupIds -> vpcSecurityGroupIds、Tags（Key / Value の配列 -> 文字列の写像。同じ Key が 2 度あれば MapperError）。
 * ImportTask は CloudFormation では CreateGraphUsingImportTask に切り替わり、ハンドラーは S3 などからの取り込みが終わるまで待つ。
 * 取り込み元をエミュレータに再現できないので MapperError にする（このファミリーのテンプレートは使っていない）。
 * スキーマに無い項目、Ref / Fn::GetAtt 以外の組み込み関数、Condition、ほかのリソースタイプ（GraphSnapshot を含む）も MapperError。
 *
 * 名前: GraphName は 1 文字目を残して英字と数字を同じ種類の乱数の文字に替えて送る（rds.ts の rerandomize。長さ、1 文字目、
 * ほかの文字は残すので、名前の書式・長さ・g- 接頭辞の検査は残る）。書かれていなければ CloudFormation と同じく名前を作る。
 *
 * 往復: GetGraph の出力は入力と同じ camelCase の名前（名前は name）。エンドポイントは vpcId と subnetIds（順不同）を比べる
 * （エミュレータ 1.0.1111 の GetPrivateGraphEndpoint はセキュリティグループを返さないので比べない）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateSecurityGroupCommand, CreateSubnetCommand, CreateVpcCommand, DeleteSecurityGroupCommand, DeleteSubnetCommand, DeleteVpcCommand, EC2Client,
} from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateGraphCommand, CreatePrivateGraphEndpointCommand, DeleteGraphCommand, DeletePrivateGraphEndpointCommand, GetGraphCommand,
  GetPrivateGraphEndpointCommand, ListTagsForResourceCommand, NeptuneGraphClient, UpdateGraphCommand,
} from '@aws-sdk/client-neptune-graph';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';
import { rerandomize } from './rds';

// ---------------------------------------------------------------- constants

export const GRAPH = 'AWS::NeptuneGraph::Graph';
export const ENDPOINT = 'AWS::NeptuneGraph::PrivateGraphEndpoint';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';

/** CloudFormation のレジストリスキーマにある書ける項目（GraphArn / GraphId / Endpoint / Status / CreateTime は読み取り専用）。 */
export const GRAPH_FIELDS: readonly string[] = [
  'DeletionProtection', 'GraphName', 'ImportTask', 'KmsKeyIdentifier', 'ProvisionedMemory', 'PublicConnectivity', 'ReplicaCount', 'Tags',
  'VectorSearchConfiguration',
];
export const ENDPOINT_FIELDS: readonly string[] = ['GraphIdentifier', 'SecurityGroupIds', 'SubnetIds', 'VpcId'];
/** 前提として作るリソースが受け付ける項目（それ以外は MapperError。Tags と DNS の設定は送らない）。 */
const PREREQ_FIELDS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['CidrBlock', 'EnableDnsHostnames', 'EnableDnsSupport', 'Tags'],
  [SUBNET]: ['AvailabilityZone', 'CidrBlock', 'Tags', 'VpcId'],
  [SG]: ['GroupDescription', 'GroupName', 'Tags', 'VpcId'],
};
const PREREQ_ORDER = [VPC, SUBNET, SG];
/** Fn::GetAtt で読めて、Ref と同じ値になる属性。 */
const GETATT_SAME_AS_REF: Readonly<Record<string, string>> = { [GRAPH]: 'GraphId', [VPC]: 'VpcId', [SUBNET]: 'SubnetId', [SG]: 'GroupId' };

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));
const token = (id: string) => `\${cdkpf:ref:${id}}`;
const TOKEN_RE = /\$\{cdkpf:ref:([^}]+)\}/g;

// ---------------------------------------------------------------- mapper

type Resources = Record<string, any>;

/** 文字列の値。Ref / Fn::GetAtt はテンプレートの VPC・サブネット・SG・グラフだけトークンにする。 */
function str(v: unknown, where: string, resources: Resources): string {
  if (isObj(v) && Object.keys(v).length === 1) {
    if (typeof v.Ref === 'string') {
      const t = resources[v.Ref]?.Type;
      if (t === undefined || !(t in GETATT_SAME_AS_REF)) throw new MapperError(`${where}: Ref to ${v.Ref} is not supported`);
      return token(v.Ref);
    }
    const ga = v['Fn::GetAtt'];
    if (ga !== undefined) {
      const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
      const t = resources[id]?.Type;
      if (t === undefined || GETATT_SAME_AS_REF[t] !== attr) throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} is not supported`);
      return token(id);
    }
  }
  if (intrinsic(v)) throw new MapperError(`${where}: intrinsic functions are not supported`);
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

function integer(v: unknown, where: string): number {
  if (intrinsic(v)) throw new MapperError(`${where}: intrinsic functions are not supported`);
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (intrinsic(v)) throw new MapperError(`${where}: intrinsic functions are not supported`);
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

function list(v: unknown, where: string, resources: Resources): string[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((x, i) => str(x, `${where}[${i}]`, resources));
}

function tagMap(v: unknown, where: string): Record<string, string> {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  const tags: Record<string, string> = {};
  v.forEach((t, i) => {
    if (!isObj(t) || Object.keys(t).some((x) => x !== 'Key' && x !== 'Value')) throw new MapperError(`${where}[${i}]: not a {Key, Value} tag`);
    const key = str(t.Key, `${where}[${i}].Key`, {});
    if (key in tags) throw new MapperError(`${where}[${i}]: duplicate tag key ${JSON.stringify(key)} cannot be expressed as a map`);
    tags[key] = str(t.Value ?? '', `${where}[${i}].Value`, {});
  });
  return tags;
}

function checkFields(p: unknown, fields: readonly string[], where: string): Record<string, any> {
  const props = p === undefined ? {} : p;
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  const unknown = Object.keys(props).filter((k) => !fields.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  return props;
}

export interface Call {
  readonly logicalId: string;
  readonly input: Record<string, unknown>;
}
export interface Prereq extends Call { readonly type: string }
export interface NeptuneGraphApiInput {
  readonly prereqs: Prereq[];
  readonly graphs: Call[];
  readonly endpoints: Call[];
}

/** 書かれていないグラフ名の代わり（CloudFormation はスタック名と乱数から作る）。 */
export const generatedName = (logicalId: string) => `\${cdkpf:name:${logicalId}}`;

export function mapGraph(props: unknown, logicalId: string, resources: Resources = {}): Call {
  const where = `${logicalId}.Properties`;
  const p = checkFields(props, GRAPH_FIELDS, where);
  const input: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    const at = `${where}.${k}`;
    switch (k) {
      case 'GraphName': input.graphName = str(v, at, {}); break;
      case 'KmsKeyIdentifier': input.kmsKeyIdentifier = str(v, at, resources); break;
      case 'ProvisionedMemory': input.provisionedMemory = integer(v, at); break;
      case 'ReplicaCount': input.replicaCount = integer(v, at); break;
      case 'PublicConnectivity': input.publicConnectivity = bool(v, at); break;
      case 'DeletionProtection': input.deletionProtection = bool(v, at); break;
      case 'Tags': input.tags = tagMap(v, at); break;
      case 'VectorSearchConfiguration': {
        const vc = checkFields(v, ['VectorSearchDimension'], at);
        input.vectorSearchConfiguration = vc.VectorSearchDimension === undefined ? {} : { dimension: integer(vc.VectorSearchDimension, `${at}.VectorSearchDimension`) };
        break;
      }
      default:
        // ImportTask: CloudFormation は CreateGraphUsingImportTask を呼び、取り込みが終わるまで待つ
        throw new MapperError(`${at}: ImportTask (CreateGraphUsingImportTask from S3 or Neptune) is not mapped`);
    }
  }
  if (input.graphName === undefined) input.graphName = generatedName(logicalId);
  return { logicalId, input };
}

export function mapEndpoint(props: unknown, logicalId: string, resources: Resources = {}): Call {
  const where = `${logicalId}.Properties`;
  const p = checkFields(props, ENDPOINT_FIELDS, where);
  const input: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    const at = `${where}.${k}`;
    if (k === 'GraphIdentifier') input.graphIdentifier = str(v, at, resources);
    else if (k === 'VpcId') input.vpcId = str(v, at, resources);
    else if (k === 'SubnetIds') input.subnetIds = list(v, at, resources);
    else input.vpcSecurityGroupIds = list(v, at, resources);
  }
  return { logicalId, input };
}

function mapPrereq(type: string, props: unknown, logicalId: string, resources: Resources): Prereq {
  const where = `${logicalId}.Properties`;
  const p = checkFields(props, PREREQ_FIELDS[type], where);
  const input: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    if (k === 'Tags' || k.startsWith('EnableDns')) continue;
    input[k] = str(v, `${where}.${k}`, resources);
  }
  return { logicalId, type, input };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

export function toApiInput(template: any): NeptuneGraphApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Resources = template.Resources;
  const out: NeptuneGraphApiInput = { prereqs: [], graphs: [], endpoints: [] };
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const d = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    for (const x of d) if (typeof x !== 'string' || !resources[x]) throw new MapperError(`${id}.DependsOn: ${JSON.stringify(x)} is not a resource`);
    if (r.Type === GRAPH) out.graphs.push(mapGraph(r.Properties, id, resources));
    else if (r.Type === ENDPOINT) out.endpoints.push(mapEndpoint(r.Properties, id, resources));
    else if (PREREQ_FIELDS[r.Type]) out.prereqs.push(mapPrereq(r.Type, r.Properties, id, resources));
    else throw new MapperError(`${id}: resource type ${r.Type} is not mapped`);
  }
  if (!out.graphs.length && !out.endpoints.length) throw new MapperError(`no ${GRAPH} or ${ENDPOINT}`);
  out.prereqs.sort((a, b) => PREREQ_ORDER.indexOf(a.type) - PREREQ_ORDER.indexOf(b.type) || a.logicalId.localeCompare(b.logicalId));
  return out;
}

/** 書かれたグラフ名 / 生成名のトークン -> 送る名前（1 文字目を残して英字と数字だけ乱数に替える）。 */
export function nameMap(input: NeptuneGraphApiInput): Map<string, string> {
  const m = new Map<string, string>();
  const hex = randomBytes(3).toString('hex');
  for (const g of input.graphs) {
    const n = g.input.graphName as string;
    if (m.has(n)) continue;
    m.set(n, n === generatedName(g.logicalId) ? `cdkpf-${g.logicalId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 20) || 'g'}-${hex}` : n.slice(0, 1) + rerandomize(n.slice(1)));
  }
  return m;
}

/** トークンを実際の id に置き換える。 */
export function replaceTokens<T>(v: T, refs: Readonly<Record<string, string>>): T {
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

const NOT_ECHOED = new Set(['tags', 'vpcSecurityGroupIds', 'graphName', 'graphIdentifier']);
const UNORDERED = new Set(['subnetIds']);

/** 送った入力のうち、Get が違う値で返した（または返さなかった）項目。 */
export function roundTrip(input: Record<string, unknown>, got: any, tags: Record<string, string> | undefined, at = ''): string[] {
  const out: string[] = [];
  const c = (x: unknown) => JSON.stringify(canonicalJson(x));
  if (typeof input.graphName === 'string' && got?.name !== input.graphName) out.push(`${at}graphName: submitted ${JSON.stringify(input.graphName)} != returned ${JSON.stringify(got?.name)}`);
  for (const [k, v] of Object.entries(input)) {
    if (NOT_ECHOED.has(k)) continue;
    const g = got?.[k];
    if (g === undefined) { out.push(`${at}${k}: missing in Get response`); continue; }
    const same = UNORDERED.has(k) && Array.isArray(v) && Array.isArray(g) ? c([...v].sort()) === c([...g].sort()) : c(v) === c(g);
    if (!same) out.push(`${at}${k}: submitted ${JSON.stringify(v)} != returned ${JSON.stringify(g)}`);
  }
  const sentTags = input.tags as Record<string, string> | undefined;
  if (sentTags) {
    for (const [k, v] of Object.entries(sentTags)) {
      if (tags?.[k] !== v) out.push(`${at}tags.${k}: submitted ${JSON.stringify(v)} != returned ${JSON.stringify(tags?.[k])}`);
    }
  }
  return out;
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly ng: NeptuneGraphClient; readonly ec2: EC2Client }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { ng: new NeptuneGraphClient(clientConfig(conn)), ec2: new EC2Client(clientConfig(conn)) };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const notFound = (e: any) => /NotFound/.test(String(e?.name ?? e?.Code ?? ''));
const TRANSITIONAL = new Set(['CREATING', 'UPDATING', 'DELETING', 'RESETTING', 'SNAPSHOTTING', 'IMPORTING', 'STARTING', 'STOPPING']);

type Getter = () => Promise<any>;

async function settle(get: Getter): Promise<{ status?: string; got?: any }> {
  for (let i = 0; i < 300; i++) {
    const got = await get();
    const status = got?.status;
    if (status === undefined || !TRANSITIONAL.has(status)) return { status, got };
    await sleep(200);
  }
  return { status: 'CREATING' };
}

/** 消して、消えるまで待つ（残すとグラフの削除やエミュレータの上限で後の変異体が偽の疑いになる）。 */
async function remove(get: Getter, del: () => Promise<unknown>): Promise<void> {
  await settle(get).catch(() => undefined);
  for (let i = 0; ; i++) {
    try {
      await del();
      break;
    } catch (e) {
      if (notFound(e)) return;
      if (i >= 50) throw e;
      await sleep(200);
    }
  }
  for (let i = 0; i < 300; i++) {
    try {
      await get();
    } catch (e) {
      if (notFound(e)) return;
    }
    await sleep(200);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: NeptuneGraphApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { ng, ec2 } = clients(conn);
  const names = nameMap(input);
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/QuotaExceeded|this emulator holds at most/.test(`${se.code} ${se.message}`)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    if (/Conflict/.test(se.code) && /already exists/i.test(se.message)) return fail(`${stage} (name taken)`, e);
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const refs: Record<string, string> = {};
  const hex = randomBytes(4).toString('hex');
  try {
    for (const p of input.prereqs) {
      let send: Record<string, any>;
      try { send = replaceTokens(p.input, refs); } catch (e) { return fail('tokens', e); }
      try {
        if (p.type === VPC) {
          const id = String((await ec2.send(new CreateVpcCommand({ CidrBlock: send.CidrBlock }))).Vpc?.VpcId);
          cleanup.push(() => ec2.send(new DeleteVpcCommand({ VpcId: id })));
          refs[p.logicalId] = id;
        } else if (p.type === SUBNET) {
          const id = String((await ec2.send(new CreateSubnetCommand({ VpcId: send.VpcId, CidrBlock: send.CidrBlock, AvailabilityZone: send.AvailabilityZone }))).Subnet?.SubnetId);
          cleanup.push(() => ec2.send(new DeleteSubnetCommand({ SubnetId: id })));
          refs[p.logicalId] = id;
        } else {
          const id = String((await ec2.send(new CreateSecurityGroupCommand({
            GroupName: `cdkpf-${p.logicalId}-${hex}`, Description: send.GroupDescription ?? 'cdkpf', VpcId: send.VpcId,
          }))).GroupId);
          cleanup.push(() => ec2.send(new DeleteSecurityGroupCommand({ GroupId: id })));
          refs[p.logicalId] = id;
        }
      } catch (e) {
        return fail(`prereq ${p.type} ${p.logicalId}`, e);
      }
    }
    const created: { call: Call; get: Getter; arn?: string; send: Record<string, unknown> }[] = [];
    for (const g of input.graphs) {
      let send: Record<string, unknown>;
      try { send = replaceTokens(g.input, refs); } catch (e) { return fail('tokens', e); }
      send.graphName = names.get(send.graphName as string) ?? send.graphName;
      let id: string;
      let arn: string;
      try {
        const out = await ng.send(new CreateGraphCommand(send as any));
        id = String(out.id);
        arn = String(out.arn);
      } catch (e) {
        return reject(e, `create graph ${g.logicalId}`);
      }
      const get: Getter = async () => ng.send(new GetGraphCommand({ graphIdentifier: id }));
      cleanup.push(async () => {
        await settle(get).catch(() => undefined);
        await ng.send(new UpdateGraphCommand({ graphIdentifier: id, deletionProtection: false })).catch(() => undefined);
        await remove(get, () => ng.send(new DeleteGraphCommand({ graphIdentifier: id, skipSnapshot: true })));
      });
      refs[g.logicalId] = id;
      let s: { status?: string };
      try { s = await settle(get); } catch (e) { return fail('get', e); }
      if (s.status !== 'AVAILABLE') {
        if (s.status === 'CREATING') return { outcome: 'inconclusive', stage: 'settle', errorCode: 'CREATING', errorMessage: 'still creating after 60 s' };
        return { outcome: 'rejected', errorCode: `status:${s.status}`, errorMessage: String(s.status) };
      }
      created.push({ call: g, get, arn, send });
    }
    for (const ep of input.endpoints) {
      let send: Record<string, unknown>;
      try { send = replaceTokens(ep.input, refs); } catch (e) { return fail('tokens', e); }
      let vpcId: string;
      try {
        vpcId = String((await ng.send(new CreatePrivateGraphEndpointCommand(send as any))).vpcId);
      } catch (e) {
        return reject(e, `create endpoint ${ep.logicalId}`);
      }
      const graphIdentifier = String(send.graphIdentifier);
      const get: Getter = async () => ng.send(new GetPrivateGraphEndpointCommand({ graphIdentifier, vpcId }));
      // エンドポイントはグラフより先に消す（cleanup は逆順）
      cleanup.push(() => remove(get, () => ng.send(new DeletePrivateGraphEndpointCommand({ graphIdentifier, vpcId }))));
      let s: { status?: string };
      try { s = await settle(get); } catch (e) { return fail('get', e); }
      if (s.status !== 'AVAILABLE') {
        if (s.status === 'CREATING') return { outcome: 'inconclusive', stage: 'settle', errorCode: 'CREATING', errorMessage: 'still creating after 60 s' };
        return { outcome: 'rejected', errorCode: `status:${s.status}`, errorMessage: String(s.status) };
      }
      created.push({ call: ep, get, send });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        const got = await x.get();
        const tags = x.arn && x.send.tags ? (await ng.send(new ListTagsForResourceCommand({ resourceArn: x.arn }))).tags : undefined;
        mismatches.push(...roundTrip(x.send, got, tags, `${x.call.logicalId}.`));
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

const MAPPED = new Set([GRAPH, ENDPOINT]);
const targetIds = (template: any): string[] => Object.keys(template?.Resources ?? {}).sort()
  .filter((id) => MAPPED.has(template.Resources[id]?.Type));

/** 変異の対象: pass と fail でプロパティが違う最初のグラフ / エンドポイント、無ければ論理 ID 順で最初のもの。 */
export function targetOf(pass: any, fail?: any): string {
  const ids = targetIds(pass);
  if (!ids.length) throw new MapperError(`no ${GRAPH} or ${ENDPOINT}`);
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

const NUMBERS: Record<string, number[]> = {
  // Neptune Analytics の m-NCU は 16 / 32 / 64 / 128 / 256 / 384 / 512 / 768 / 1024 / 2048 / 3072 / 4096 ...
  ProvisionedMemory: [0, 8, 16, 17, 24, 32, 48, 64, 128, 256, 384, 512, 768, 1024, 2048, 4096, 24576, 32768],
  ReplicaCount: [-1, 0, 1, 2, 3],
  VectorSearchDimension: [0, 1, 65536, 65537],
};

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, v + 0.5])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    const numbers = NUMBERS[key];
    if (typeof v === 'number') for (const n of new Set([...numberSamples(v), ...(numbers ?? [])])) if (n !== v) yield ['number', setAt(base, at, n)];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'string' && v !== '') yield ['empty-string', setAt(base, at, '')];
  }
}

function* gDuplicates(base: P): Gen {
  for (const [at, v] of nodes(base)) if (Array.isArray(v) && v.length) yield ['duplication', setAt(base, at, [...v, v[0]])];
}

function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

const GRAPH_NAMES = ['a', 'a'.repeat(63), 'a'.repeat(64), 'a--b', 'a-', '-a', '1a', 'a_b', 'aB', 'Ab', 'g-abc', 'g-', 'gabc', 'g1-a', 'a b'];

function* gNames(base: P): Gen {
  for (const n of GRAPH_NAMES) yield ['name', { ...clone(base), GraphName: n }];
}

/** 項目を足す（pass に無いものを、よくある値で）。 */
const GRAPH_ADDITIONS: Readonly<Record<string, unknown>> = {
  PublicConnectivity: true,
  DeletionProtection: false,
  ReplicaCount: 2,
  VectorSearchConfiguration: { VectorSearchDimension: 1536 },
  KmsKeyIdentifier: 'arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012',
  Tags: [{ Key: 'k', Value: 'v' }],
};

function* gAdditions(base: P): Gen {
  for (const [k, v] of Object.entries(GRAPH_ADDITIONS)) if (!(k in base)) yield ['added', { ...clone(base), [k]: clone(v) }];
}

// ---------------------------------------------------------------- family

export const KNOWN_GAPS: KnownGap[] = [];

export const neptunegraph: ApiFamily = {
  name: 'neptunegraph',
  resourceTypes: [GRAPH, ENDPOINT],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-neptunegraph-')).sort(),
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
    const type = pass.Resources[id].Type;
    const base = clone(propsOf(pass, id));
    if (fail.Resources?.[id]?.Type === type) for (const [k, p] of gFromFail(base, propsOf(fail, id))) yield [k, withProps(pass, id, p)];
    const gens = type === GRAPH ? [gOmission, gValues, gDuplicates, gNames, gAdditions] : [gOmission, gValues, gDuplicates];
    for (const g of gens) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of targetIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(targetIds(template).map((id) => [id, propsOf(template, id)])),
};
