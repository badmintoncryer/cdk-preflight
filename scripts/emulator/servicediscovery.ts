/**
 * emulator-sweep の AWS Cloud Map ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Cloud Map リソースを API で作る:
 *   AWS::ServiceDiscovery::HttpNamespace       -> CreateHttpNamespace（GetOperation で終わるまで待つ、FAIL は拒否）、GetNamespace で往復
 *   AWS::ServiceDiscovery::PrivateDnsNamespace -> CreatePrivateDnsNamespace（同上）、GetNamespace
 *   AWS::ServiceDiscovery::PublicDnsNamespace  -> CreatePublicDnsNamespace（同上）、GetNamespace
 *   AWS::ServiceDiscovery::Service             -> CreateService（+ ServiceAttributes を UpdateServiceAttributes）、GetService / GetServiceAttributes
 *   AWS::ServiceDiscovery::Instance            -> RegisterInstance（InstanceAttributes -> Attributes、GetOperation で待つ）、GetInstance
 * 参照の順（Ref / GetAtt / Fn::Sub / DependsOn）に作り、片付けは逆順（インスタンスの登録解除と名前空間の削除は
 * 非同期の操作なので GetOperation で終わるまで待つ。待たないと次の変異体が名前の重複で落ちる）。
 *
 * 名前: 書かれたとおりに送る（名前空間の名前は DNS 名そのものなので、振り直すと名前の書式の検査が変わる）。
 * その代わり呼び出しの前にエミュレータの Cloud Map に残っているもの（前の呼び出しの取りこぼし）を全部消す。
 * このファミリーはエミュレータを専有する前提（並べて sweep しない）。Service の Name と Instance の InstanceId が
 * 書かれていなければ CloudFormation と同じく生成する。CreatorRequestId は呼び出しごとに乱数。
 *
 * 前提リソース: プライベート名前空間の Vpc はエミュレータが引く（`The VPC: vpc-4331593e not found in region
 * us-east-1` で操作が FAIL、2026-12-13 に実測）ので、接続ごとに 1 つ VPC をエミュレータの EC2 に作り、リテラルの VPC ID
 * と AWS::EC2::VPC への Ref をそれに差し替える。AWS::EC2::Instance（AWS_EC2_INSTANCE_ID）と
 * AWS::ElasticLoadBalancingV2::LoadBalancer（AWS_ALIAS_DNS_NAME）は作らずに、形だけ正しい ID / DNS 名で代える。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-servicediscovery の Create*Request$ / RegisterInstanceRequest$）をたどって写す。
 * CloudFormation と API は同じ名前（PascalCase）で、違うのは Instance の InstanceAttributes -> Attributes と、
 * Service の ServiceAttributes（CreateService の入力に無く、UpdateServiceAttributes で別に送る）だけ。
 * それ以外の知らない項目は MapperError（黙って捨てない）。
 */
import { createHash, randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateVpcCommand, EC2Client } from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  ChangeResourceRecordSetsCommand, DeleteHostedZoneCommand, ListHostedZonesCommand, ListResourceRecordSetsCommand, Route53Client,
} from '@aws-sdk/client-route-53';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as sdSdk from '@aws-sdk/client-servicediscovery';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateHttpNamespaceCommand, CreatePrivateDnsNamespaceCommand, CreatePublicDnsNamespaceCommand, CreateServiceCommand,
  DeleteNamespaceCommand, DeleteServiceCommand, DeregisterInstanceCommand, GetInstanceCommand, GetNamespaceCommand,
  GetOperationCommand, GetServiceAttributesCommand, GetServiceCommand, ListInstancesCommand, ListNamespacesCommand,
  ListServicesCommand, RegisterInstanceCommand, ServiceDiscoveryClient, UpdateServiceAttributesCommand,
} from '@aws-sdk/client-servicediscovery';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::ServiceDiscovery::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

export type Kind = 'http' | 'private' | 'public' | 'service' | 'instance';
/** 同じ深さのときに作る順。 */
const KINDS: readonly Kind[] = ['http', 'private', 'public', 'service', 'instance'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}HttpNamespace`]: 'http',
  [`${NS}PrivateDnsNamespace`]: 'private',
  [`${NS}PublicDnsNamespace`]: 'public',
  [`${NS}Service`]: 'service',
  [`${NS}Instance`]: 'instance',
};
const NAMESPACE_KINDS: ReadonlySet<Kind> = new Set(['http', 'private', 'public']);

const VPC = 'AWS::EC2::VPC';
const EC2_INSTANCE = 'AWS::EC2::Instance';
const LB = 'AWS::ElasticLoadBalancingV2::LoadBalancer';
const STAND_IN_TYPES = new Set([VPC, EC2_INSTANCE, LB]);

export const idToken = (id: string) => `\${cdkpf:id:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
export const zoneToken = (id: string) => `\${cdkpf:zone:${id}}`;
/** CloudFormation が生成する名前の代わり（API 入力は決定的に、call で乱数に替える）。 */
export const genToken = (id: string) => `\${cdkpf:gen:${id}}`;
/** 接続ごとにエミュレータに作る VPC。 */
export const VPC_TOKEN = '${cdkpf:vpc}';
const TOKEN_RE = /\$\{cdkpf:(id|arn|zone|gen):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);
const lc = (id: string) => id.toLowerCase().replace(/[^a-z0-9]/g, '');

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** スタンドインの値（論理 ID から決定的に）。VPC は接続ごとに作るものに差し替える。 */
export function standIn(type: string, id: string, attr?: string): string | undefined {
  switch (type) {
    case VPC: return attr === undefined || attr === 'VpcId' ? VPC_TOKEN : undefined;
    case EC2_INSTANCE: return attr === undefined || attr === 'InstanceId' ? `i-${hexOf(id, 17)}` : undefined;
    case LB:
      if (attr === 'DNSName') return `cdkpf-${lc(id).slice(0, 20)}-${parseInt(hexOf(id, 8), 16)}.${REGION}.elb.amazonaws.com`;
      return attr === undefined || attr === 'LoadBalancerArn'
        ? `arn:aws:elasticloadbalancing:${REGION}:${EMULATOR_ACCOUNT}:loadbalancer/app/cdkpf-${lc(id)}/${hexOf(id, 16)}` : undefined;
    default: return undefined;
  }
}

/** Ref / GetAtt の値。Cloud Map は Ref も GetAtt Id も同じ ID（Instance の Ref は InstanceId）。 */
function refValue(resources: Record<string, any>, id: string, attr?: string): string | undefined {
  const t = typeof id === 'string' ? resources[id]?.Type : undefined;
  if (t === undefined) return undefined;
  const kind = KIND_OF[t];
  if (kind === undefined) return standIn(t, id, attr);
  if (kind === 'instance') return attr === undefined ? idToken(id) : undefined;
  if (attr === undefined || attr === 'Id') return idToken(id);
  if (attr === 'Arn') return arnToken(id);
  if (attr === 'HostedZoneId' && (kind === 'private' || kind === 'public')) return zoneToken(id);
  if (attr === 'Name' && kind === 'service') return idToken(`${id}#name`);
  return undefined;
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? refValue(resources, v.Ref) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? [ga.split('.')[0], ga.split('.').slice(1).join('.')] : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? refValue(resources, id, attr) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const i = name.indexOf('.');
      const r = i < 0 ? refValue(resources, name) : refValue(resources, name.slice(0, i), name.slice(i + 1));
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
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'number') return x[0];
  return x;
};

/** CloudFormation の Json（InstanceAttributes / ServiceAttributes）を API の文字列マップに。値は文字列だけ。 */
function stringMap(v: unknown, where: string): Record<string, string> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  const out: Record<string, string> = {};
  for (const [k, x] of Object.entries(v)) {
    if (typeof x !== 'string') throw new MapperError(`${where}.${k}: not a string: ${JSON.stringify(x)}`);
    out[k] = x;
  }
  return out;
}

/** CloudFormation の値を SDK スキーマの型に写す（名前は同じ）。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) return stringMap(v, where);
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
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const i = k === 'CreatorRequestId' ? -1 : names.indexOf(k);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[k] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) return stringMap(v, where);
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA: Readonly<Record<Kind, any>> = {
  http: (sdSdk as any)['CreateHttpNamespaceRequest$'],
  private: (sdSdk as any)['CreatePrivateDnsNamespaceRequest$'],
  public: (sdSdk as any)['CreatePublicDnsNamespaceRequest$'],
  service: (sdSdk as any)['CreateServiceRequest$'],
  instance: (sdSdk as any)['RegisterInstanceRequest$'],
};

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly input: Record<string, unknown>;
  /** Service の ServiceAttributes（UpdateServiceAttributes）。 */
  readonly attributes?: Record<string, string>;
  /** 先に作るもの（参照と DependsOn）。 */
  readonly deps: string[];
}

export interface CloudMapApiInput {
  /** 作る順。 */
  readonly calls: ResourceCall[];
}

function tokenRefs(v: unknown): string[] {
  const out = new Set<string>();
  for (const m of JSON.stringify(v).matchAll(TOKEN_RE)) if (m[1] !== 'gen') out.add(m[2].replace(/#name$/, ''));
  return [...out];
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p0 = props === undefined ? {} : props;
  if (!isObj(p0)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const p = resolveValue(p0, resources, where) as Record<string, any>;
  if ('CreatorRequestId' in p) throw new MapperError(`unhandled fields in ${where}: CreatorRequestId`);
  let attributes: Record<string, string> | undefined;
  if (kind === 'service' && 'ServiceAttributes' in p) {
    attributes = stringMap(p.ServiceAttributes, `${where}.ServiceAttributes`);
    // 空の ServiceAttributes を CloudFormation は送らない（2026-12-13 us-east-1: ServiceAttributes {} の Service が
    // CREATE_COMPLETE、API の UpdateServiceAttributes は {} を長さ 1 未満で拒否する）
    if (Object.keys(attributes).length === 0) attributes = undefined;
    delete p.ServiceAttributes;
  }
  if (kind === 'instance') {
    if ('Attributes' in p) throw new MapperError(`unhandled fields in ${where}: Attributes`);
    if ('InstanceAttributes' in p) { p.Attributes = p.InstanceAttributes; delete p.InstanceAttributes; }
  }
  const input = toShape(p, SCHEMA[kind], where) as Record<string, unknown>;
  // API では必須。CloudFormation は書かれていなければ生成する
  if (kind === 'service' && input.Name === undefined) input.Name = genToken(logicalId);
  if (kind === 'instance' && input.InstanceId === undefined) input.InstanceId = genToken(logicalId);
  return { logicalId, kind, input, ...(attributes ? { attributes } : {}), deps: tokenRefs([input, attributes ?? {}]) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

export function toApiInput(template: any): CloudMapApiInput {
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
    const type = String(r.Type);
    // スタンドインはプロパティを見ない（エミュレータに作らない）
    if (STAND_IN_TYPES.has(type)) continue;
    const c = mapResource(type, r.Properties, id, resources);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...c.deps, ...dependsOn.filter((d: unknown) => typeof d === 'string' && KIND_OF[resources[d]?.Type] !== undefined)])];
    calls.push({ ...c, deps });
  }
  if (!calls.length) throw new MapperError('no AWS::ServiceDiscovery resource');
  return { calls: topoSort(calls) };
}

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

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, values: { id: Record<string, string>; arn: Record<string, string>; zone: Record<string, string>; gen: Record<string, string>; vpc: string }): T {
  const s = JSON.stringify(v).split(VPC_TOKEN).join(values.vpc).replace(TOKEN_RE, (m, k: 'id' | 'arn' | 'zone' | 'gen', id: string) => {
    const x = values[k][id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly sd: ServiceDiscoveryClient; readonly ec2: EC2Client; readonly r53: Route53Client; vpc?: Promise<string> }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const sd = new ServiceDiscoveryClient(clientConfig(conn));
    localOnly(sd, host);
    const ec2 = new EC2Client(clientConfig(conn));
    localOnly(ec2, host);
    const r53 = new Route53Client(clientConfig(conn));
    localOnly(r53, host);
    c = { sd, ec2, r53 };
    clientCache.set(conn, c);
  }
  return c;
}

/** 接続ごとに 1 つ作る VPC（プライベート名前空間の Vpc の差し替え先）。消さない（エミュレータの状態はメモリだけ）。 */
function sharedVpc(cs: Clients): Promise<string> {
  cs.vpc ??= cs.ec2.send(new CreateVpcCommand({ CidrBlock: '10.0.0.0/16' })).then((r) => String(r.Vpc?.VpcId));
  cs.vpc.catch(() => { cs.vpc = undefined; });
  return cs.vpc;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** 非同期の操作が終わるまで待つ。 */
async function waitOperation(c: ServiceDiscoveryClient, operationId: string): Promise<{ status: string; code: string; message: string; target?: string }> {
  let op: any = {};
  for (let i = 0; i < 120; i++) {
    op = (await c.send(new GetOperationCommand({ OperationId: operationId }))).Operation ?? {};
    const st = String(op.Status ?? '');
    if (st === 'SUCCESS' || st === 'FAIL') break;
    await sleep(100);
  }
  const targets = op.Targets ?? {};
  return { status: String(op.Status ?? ''), code: String(op.ErrorCode ?? ''), message: String(op.ErrorMessage ?? ''), target: targets.NAMESPACE ?? targets.INSTANCE ?? targets.SERVICE };
}

/**
 * 取りこぼしを全部消す（インスタンス -> サービス -> 名前空間 -> 名前空間の無いホストゾーン）。このファミリーはエミュレータを
 * 専有する前提。最初の sweep で、名前空間が消えたのにプライベートホストゾーンだけ残り、同じ名前の名前空間が
 * `The VPC ... has already been associated with the hosted zone` で FAIL し続けた（2026-12-13、原因は特定できず）ので、
 * ホストゾーンも消す。
 */
async function wipe(c: ServiceDiscoveryClient, r53: Route53Client): Promise<void> {
  const services = (await c.send(new ListServicesCommand({ MaxResults: 100 }))).Services ?? [];
  for (const s of services) {
    const insts = (await c.send(new ListInstancesCommand({ ServiceId: s.Id!, MaxResults: 100 })).catch(() => ({ Instances: [] as any[] }))).Instances ?? [];
    for (const i of insts) {
      const r = await c.send(new DeregisterInstanceCommand({ ServiceId: s.Id!, InstanceId: i.Id! })).catch(() => undefined);
      if (r?.OperationId) await waitOperation(c, r.OperationId).catch(() => undefined);
    }
    await c.send(new DeleteServiceCommand({ Id: s.Id! })).catch(() => undefined);
  }
  const nss = (await c.send(new ListNamespacesCommand({ MaxResults: 100 }))).Namespaces ?? [];
  for (const n of nss) {
    const r = await c.send(new DeleteNamespaceCommand({ Id: n.Id! })).catch(() => undefined);
    if (r?.OperationId) await waitOperation(c, r.OperationId).catch(() => undefined);
  }
  const zones = (await r53.send(new ListHostedZonesCommand({}))).HostedZones ?? [];
  for (const z of zones) {
    const rrs = (await r53.send(new ListResourceRecordSetsCommand({ HostedZoneId: z.Id! })).catch(() => ({ ResourceRecordSets: [] as any[] }))).ResourceRecordSets ?? [];
    const changes = rrs.filter((x: any) => x.Type !== 'NS' && x.Type !== 'SOA').map((x: any) => ({ Action: 'DELETE' as const, ResourceRecordSet: x }));
    if (changes.length) await r53.send(new ChangeResourceRecordSetsCommand({ HostedZoneId: z.Id!, ChangeBatch: { Changes: changes } })).catch(() => undefined);
    await r53.send(new DeleteHostedZoneCommand({ Id: z.Id! })).catch(() => undefined);
  }
}

/**
 * 往復比較用: 送ったが Get に出ない項目（Vpc、Tags、CreatorRequestId、ServiceId、空の Description、登録時だけの
 * AWS_INIT_HEALTH_STATUS）を外す（エミュレータで実測、2026-12-13）。
 */
export function roundTripView(kind: Kind, input: Record<string, unknown>): Record<string, unknown> {
  const v = clone(input);
  delete v.Tags;
  delete v.CreatorRequestId;
  delete v.Vpc;
  if (v.Description === '') delete v.Description;
  if (kind === 'instance') {
    if (isObj(v.Attributes)) delete v.Attributes.AWS_INIT_HEALTH_STATUS;
    delete v.ServiceId;
    v.Id = v.InstanceId;
    delete v.InstanceId;
  }
  return v;
}

interface Created { readonly kind: Kind; readonly logicalId: string; readonly input: Record<string, any>; readonly id: string; attributes?: Record<string, string> }

async function getOf(c: ServiceDiscoveryClient, x: Created): Promise<any> {
  if (NAMESPACE_KINDS.has(x.kind)) return (await c.send(new GetNamespaceCommand({ Id: x.id }))).Namespace;
  if (x.kind === 'service') return (await c.send(new GetServiceCommand({ Id: x.id }))).Service;
  return (await c.send(new GetInstanceCommand({ ServiceId: x.input.ServiceId, InstanceId: x.id }))).Instance;
}

async function removeOf(c: ServiceDiscoveryClient, x: Created): Promise<void> {
  if (x.kind === 'instance') {
    const r = await c.send(new DeregisterInstanceCommand({ ServiceId: x.input.ServiceId, InstanceId: x.id }));
    if (r.OperationId) await waitOperation(c, r.OperationId);
  } else if (x.kind === 'service') {
    await c.send(new DeleteServiceCommand({ Id: x.id }));
  } else {
    const r = await c.send(new DeleteNamespaceCommand({ Id: x.id }));
    if (r.OperationId) await waitOperation(c, r.OperationId);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: CloudMapApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.sd;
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
  const hex = randomBytes(4).toString('hex');
  const values = { id: {} as Record<string, string>, arn: {} as Record<string, string>, zone: {} as Record<string, string>, gen: {} as Record<string, string>, vpc: '' };
  for (const r of input.calls) values.gen[r.logicalId] = r.kind === 'instance' ? `cdkpf-${lc(r.logicalId).slice(0, 20)}-${hex}` : `cdkpf${lc(r.logicalId).slice(0, 20)}${hex}`;
  try {
    await wipe(c, cs.r53);
  } catch (e) {
    return fail('wipe', e);
  }
  if (JSON.stringify(input).includes(VPC_TOKEN) || input.calls.some((r) => r.kind === 'private')) {
    try {
      values.vpc = await sharedVpc(cs);
    } catch (e) {
      return fail('vpc', e);
    }
  }
  try {
    const created: Created[] = [];
    for (const r of input.calls) {
      let send: Record<string, any>;
      let attributes: Record<string, string> | undefined;
      try {
        send = replaceTokens(r.input, values);
        attributes = r.attributes ? replaceTokens(r.attributes, values) : undefined;
      } catch (e) {
        return fail('tokens', e);
      }
      // リテラルの VPC ID もエミュレータの VPC に（エミュレータは VPC を引く）
      if (r.kind === 'private' && typeof send.Vpc === 'string' && /^vpc-[0-9a-f]+$/.test(send.Vpc)) send.Vpc = values.vpc;
      const req = { ...send, CreatorRequestId: `cdkpf-${randomBytes(8).toString('hex')}` };
      let id: string;
      try {
        if (NAMESPACE_KINDS.has(r.kind)) {
          const res = r.kind === 'http' ? await c.send(new CreateHttpNamespaceCommand(req as any))
            : r.kind === 'private' ? await c.send(new CreatePrivateDnsNamespaceCommand(req as any))
              : await c.send(new CreatePublicDnsNamespaceCommand(req as any));
          const op = await waitOperation(c, String(res.OperationId));
          if (op.target) {
            const nsId = op.target;
            cleanup.push(() => removeOf(c, { kind: r.kind, logicalId: r.logicalId, input: send, id: nsId }));
          }
          if (op.status !== 'SUCCESS') return { outcome: 'rejected', errorCode: op.code || op.status, errorMessage: op.message };
          id = String(op.target);
        } else if (r.kind === 'service') {
          const res = await c.send(new CreateServiceCommand(req as any));
          id = String(res.Service?.Id);
          values.id[`${r.logicalId}#name`] = String(res.Service?.Name);
          const sid = id;
          cleanup.push(() => removeOf(c, { kind: 'service', logicalId: r.logicalId, input: send, id: sid }));
          if (attributes) await c.send(new UpdateServiceAttributesCommand({ ServiceId: id, Attributes: attributes }));
        } else {
          const res = await c.send(new RegisterInstanceCommand(req as any));
          const op = await waitOperation(c, String(res.OperationId));
          id = String(send.InstanceId);
          cleanup.push(() => removeOf(c, { kind: 'instance', logicalId: r.logicalId, input: send, id }));
          if (op.status !== 'SUCCESS') return { outcome: 'rejected', errorCode: op.code || op.status, errorMessage: op.message };
        }
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      values.id[r.logicalId] = id;
      const x: Created = { kind: r.kind, logicalId: r.logicalId, input: send, id, ...(attributes ? { attributes } : {}) };
      if (NAMESPACE_KINDS.has(r.kind) || r.kind === 'service') {
        try {
          const got = await getOf(c, x);
          values.arn[r.logicalId] = String(got?.Arn ?? '');
          values.zone[r.logicalId] = String(got?.Properties?.DnsProperties?.HostedZoneId ?? '');
        } catch (e) {
          return fail(`get ${r.logicalId}`, e);
        }
      }
      created.push(x);
    }
    const mismatches: string[] = [];
    for (const x of created) {
      let got: any;
      try {
        got = await getOf(c, x);
      } catch (e) {
        return fail('get', e);
      }
      // GetNamespace は DnsProperties に HostedZoneId を足し、HttpProperties も返す（subset で見るので比べない）
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.kind, x.input)), canonicalJson(got ?? {}), `${x.logicalId}.`));
      if (x.attributes) {
        try {
          const a = await c.send(new GetServiceAttributesCommand({ ServiceId: x.id }));
          mismatches.push(...subsetMismatches(canonicalJson(x.attributes), canonicalJson(a.ServiceAttributes?.Attributes ?? {}), `${x.logicalId}.ServiceAttributes.`));
        } catch (e) {
          return fail('get attributes', e);
        }
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする Cloud Map リソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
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
  Type: ['A', 'AAAA', 'CNAME', 'SRV', 'HTTP', 'HTTPS', 'TCP', 'a', 'http'],
  RoutingPolicy: ['MULTIVALUE', 'WEIGHTED', 'multivalue'],
  AWS_INIT_HEALTH_STATUS: ['HEALTHY', 'UNHEALTHY', 'healthy', 'UNKNOWN', ''],
};
/** 数値の項目ごとの境界（ドキュメントの範囲の両側）。 */
const BOUNDS: Record<string, number[]> = {
  TTL: [-1, 0, 1, 2147483647, 2147483648],
  FailureThreshold: [0, 1, 10, 11],
  AWS_INSTANCE_PORT: [0, 1, 65535, 65536],
};
/** 文字列の項目ごとの代表（書式・範囲の両側）。 */
const STRINGS: Record<string, string[]> = {
  ResourcePath: ['/', '/health', 'health', '', `/${'a'.repeat(254)}`, `/${'a'.repeat(255)}`],
  AWS_INSTANCE_IPV4: ['10.0.0.1', '192.168.1.1', '127.0.0.1', '169.254.1.1', '8.8.8.8', '300.1.1.1', '10.0.0', 'fd00::1', ''],
  AWS_INSTANCE_IPV6: ['fd00::1', '2600:1f18::1', '::1', '10.0.0.1', 'zz::1', ''],
  AWS_INSTANCE_PORT: ['0', '1', '65535', '65536', 'a', ''],
  AWS_INSTANCE_CNAME: ['example.com', 'a b.example.com', '', `${'a'.repeat(64)}.com`],
  AWS_ALIAS_DNS_NAME: ['example.com', 'dualstack.x.us-east-1.elb.amazonaws.com', ''],
  AWS_EC2_INSTANCE_ID: ['i-0123456789abcdef0', 'i-1', 'x', ''],
  InstanceId: ['inst1', 'a'.repeat(64), 'a'.repeat(65), 'a b', 'a/b', 'a_b-c.d', ''],
  Description: ['', 'a'.repeat(1024), 'a'.repeat(1025)],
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
    if (key === undefined || key === 'Name') continue;
    if (typeof v === 'number') for (const n of numberSamples(v, key)) yield ['number', setAt(base, at, n)];
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const strs = STRINGS[key];
    if (strs) for (const e of strs) if (e !== v) yield ['format', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && !strs) yield ['empty-string', setAt(base, at, '')];
  }
}

/** 項目を足す（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Record<Kind, [Path, unknown[]][]>> = {
  http: [[['Description'], ['d']]],
  private: [[['Description'], ['d']], [['Properties', 'DnsProperties', 'SOA', 'TTL'], [0, 60, 2147483647, 2147483648]]],
  public: [[['Description'], ['d']], [['Properties', 'DnsProperties', 'SOA', 'TTL'], [0, 60, 2147483647, 2147483648]]],
  service: [
    [['Description'], ['d']],
    [['Type'], ['HTTP']],
    [['HealthCheckCustomConfig'], [{ FailureThreshold: 1 }, {}]],
    [['HealthCheckConfig'], [{ Type: 'HTTP', ResourcePath: '/', FailureThreshold: 1 }, { Type: 'TCP', FailureThreshold: 1 }, { Type: 'HTTP' }]],
    [['DnsConfig', 'RoutingPolicy'], ['MULTIVALUE', 'WEIGHTED']],
    [['ServiceAttributes'], [{ k: 'v' }, {}]],
  ],
  instance: [
    [['InstanceAttributes', 'AWS_INSTANCE_IPV4'], ['10.0.0.1', '127.0.0.1']],
    [['InstanceAttributes', 'AWS_INSTANCE_IPV6'], ['fd00::1']],
    [['InstanceAttributes', 'AWS_INSTANCE_PORT'], ['80']],
    [['InstanceAttributes', 'AWS_INSTANCE_CNAME'], ['example.com']],
    [['InstanceAttributes', 'AWS_INIT_HEALTH_STATUS'], ['HEALTHY', 'UNHEALTHY']],
    [['InstanceAttributes', 'AWS_EC2_INSTANCE_ID'], ['i-0123456789abcdef0']],
    [['InstanceAttributes', 'AWS_ALIAS_DNS_NAME'], ['x-1.us-east-1.elb.amazonaws.com']],
    [['InstanceAttributes', 'AWS_UNKNOWN'], ['x']],
    [['InstanceAttributes', 'custom'], ['v']],
  ],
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

/** DnsRecords の種類の組み合わせ（A / AAAA / CNAME / SRV の 1 つ・2 つ）。 */
function* gDnsRecords(base: P): Gen {
  if (!isObj(base.DnsConfig) || !Array.isArray(base.DnsConfig.DnsRecords)) return;
  const types = ['A', 'AAAA', 'CNAME', 'SRV'];
  const sets: string[][] = [...types.map((t) => [t]), ...types.flatMap((a, i) => types.slice(i + 1).map((b) => [a, b])), ['A', 'AAAA', 'SRV']];
  for (const s of sets) {
    yield ['dns-records', setAt(base, ['DnsConfig', 'DnsRecords'], s.map((t) => ({ Type: t, TTL: 60 })))];
  }
  yield ['dns-records', setAt(base, ['DnsConfig', 'DnsRecords'], [])];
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

const DNS_NAMES = ['example.local', 'a.local', 'local', 'Example.Local', 'a_b.local', 'a b.local', '-a.local', 'a-.local', 'a..local', '.a.local', 'a.local.',
  'éx.local', '*.local', `${'a'.repeat(63)}.local`, `${'a'.repeat(64)}.local`, `${'a.'.repeat(124)}local`, `${'a.'.repeat(125)}local`, ''];
const PUBLIC_NAMES = ['example.com', 'cdkpf-example.com', 'Example.COM', 'a_b.example.com', 'a b.example.com', '-a.example.com', 'a..example.com', 'example.com.',
  'éx.example.com', 'com', `${'a'.repeat(63)}.com`, `${'a'.repeat(64)}.com`, `${'a.'.repeat(124)}com`, `${'a.'.repeat(126)}com`, ''];
const HTTP_NAMES = ['ns', 'a', 'a.b-c_d', 'A', 'a b', 'a/b', 'a@b', 'é', 'a'.repeat(1024), 'a'.repeat(1025), ''];
const SERVICE_NAMES = ['svc', '_svc', '_http._tcp', 'Svc', 'a.b', 'a b', '-a', 'a-', 'a_b', 'é', 'a'.repeat(63), 'a'.repeat(64), 'a'.repeat(127), ''];
const NAMES: Readonly<Record<Kind, string[]>> = { http: HTTP_NAMES, private: DNS_NAMES, public: PUBLIC_NAMES, service: SERVICE_NAMES, instance: [] };

function* gNames(kind: Kind, base: P): Gen {
  if (!('Name' in base) || intrinsic(base.Name)) return;
  for (const n of NAMES[kind]) if (n !== base.Name) yield ['name', { ...clone(base), Name: n }];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const servicediscovery: ApiFamily = {
  name: 'servicediscovery',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-servicediscovery-')).sort(),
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
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gValues, gDuplicates, gDnsRecords]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gNames(kind, base)) yield [k, withProps(pass, id, p)];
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
