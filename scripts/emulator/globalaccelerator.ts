/**
 * emulator-sweep の AWS Global Accelerator ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Global Accelerator リソースを API で作る
 * （依存の順: アタッチメント -> アクセラレーター -> リスナー -> エンドポイントグループ、同じ種類の中は論理 ID 順）:
 *   AWS::GlobalAccelerator::CrossAccountAttachment -> CreateCrossAccountAttachment（Name / Principals / Resources / Tags）
 *   AWS::GlobalAccelerator::Accelerator            -> CreateAccelerator（Name / IpAddressType / IpAddresses / Enabled / Tags）、
 *                                                     FlowLogs* のどれかがあれば続けて UpdateAcceleratorAttributes
 *                                                     （CloudFormation のハンドラーも作成後にこの呼び出しで流すログを設定する。
 *                                                     pf-ga-flow-logs-require-bucket-and-prefix の evidence 参照）
 *   AWS::GlobalAccelerator::Listener               -> CreateListener（AcceleratorArn / PortRanges / Protocol / ClientAffinity）
 *   AWS::GlobalAccelerator::EndpointGroup          -> CreateEndpointGroup（項目名は同じ）
 * 受理されたら Describe*（DescribeAcceleratorAttributes、タグは ListTagsForResource）で往復を確かめ、作ったものを
 * 逆の順に消す（アクセラレーターは UpdateAccelerator で無効にしてから DeleteAccelerator。有効なままでは
 * AcceleratorNotDisabledException、リスナーが残っていれば AssociatedListenerFoundException。エミュレータで実測）。
 *
 * API は us-west-2 にしかない（CloudFormation のリソースも us-west-2 のスタックでしか作れない。既存ルールの benchRegion）。
 * エミュレータはリージョンを見ないが、クライアントは us-west-2 で作る。
 *
 * 参照: テンプレート内の Global Accelerator リソースへの Ref / Fn::GetAtt（AcceleratorArn / ListenerArn / AttachmentArn）は
 * { __ref: <論理 ID> } の印にして、呼び出し時に作ったリソースの ARN に置き換える。AWS::S3::Bucket（流すログの送り先）への
 * Ref はバケット名の代役 cdkpf-ga-flow-logs にする（エミュレータはバケットを引かない。存在しない名前で受理を実測）。
 * それ以外の組み込み関数、ほかのリソースへの参照、読み取り専用プロパティ（AcceleratorArn / DnsName / Ipv4Addresses ほか）、
 * 知らない項目は MapperError（黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。
 *
 * アカウント: テンプレートの自アカウント 123456789012 はエミュレータの 000000000000 に読み替える。
 * 冪等トークンは呼び出しのたびに新しくする（同じトークンの再送は前の結果を返すため）。
 *
 * CreateCrossAccountAttachment はエミュレータ 1.0.1111 では未実装（NotImplemented: scaffolded but not implemented）。
 * アタッチメントを含むテンプレートは inconclusive（emulator-501）になる。
 */
import { randomUUID } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateAcceleratorCommand, CreateCrossAccountAttachmentCommand, CreateEndpointGroupCommand, CreateListenerCommand,
  DeleteAcceleratorCommand, DeleteCrossAccountAttachmentCommand, DeleteEndpointGroupCommand, DeleteListenerCommand,
  DescribeAcceleratorAttributesCommand, DescribeAcceleratorCommand, DescribeCrossAccountAttachmentCommand,
  DescribeEndpointGroupCommand, DescribeListenerCommand, GlobalAcceleratorClient, ListTagsForResourceCommand,
  UpdateAcceleratorAttributesCommand, UpdateAcceleratorCommand,
} from '@aws-sdk/client-global-accelerator';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::GlobalAccelerator::';
const API_REGION = 'us-west-2';
export const EMULATOR_ACCOUNT = '000000000000';
const TEMPLATE_ACCOUNT = '123456789012';
export const BUCKET_STANDIN = 'cdkpf-ga-flow-logs';

export type Kind = 'attachment' | 'accelerator' | 'listener' | 'group';
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}CrossAccountAttachment`]: 'attachment',
  [`${NS}Accelerator`]: 'accelerator',
  [`${NS}Listener`]: 'listener',
  [`${NS}EndpointGroup`]: 'group',
};
const ORDER: readonly Kind[] = ['attachment', 'accelerator', 'listener', 'group'];
/** Ref / GetAtt で参照できる種類と、その GetAtt 名。 */
const ARN_ATTR: Readonly<Record<Kind, string>> = {
  attachment: 'AttachmentArn', accelerator: 'AcceleratorArn', listener: 'ListenerArn', group: 'EndpointGroupArn',
};
const SCAFFOLD = new Set(['AWS::S3::Bucket']);

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- mapper helpers

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

const localize = (s: string): string => s.split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);

/** 組み込み関数ではない素の値か（1 キーの Ref / Fn:: は組み込み関数）。 */
function intrinsicName(v: unknown): string | undefined {
  if (!isObj(v)) return undefined;
  const ks = Object.keys(v);
  return ks.length === 1 && (ks[0] === 'Ref' || ks[0].startsWith('Fn::')) ? ks[0] : undefined;
}

function noIntrinsic(v: unknown, where: string): void {
  const n = intrinsicName(v);
  if (n) throw new MapperError(`${where}: intrinsic ${n} is not supported`);
  if (Array.isArray(v)) v.forEach((x, i) => noIntrinsic(x, `${where}[${i}]`));
  else if (isObj(v)) for (const [k, x] of Object.entries(v)) noIntrinsic(x, `${where}.${k}`);
}

function str(v: unknown, where: string): string {
  noIntrinsic(v, where);
  if (typeof v === 'string') return localize(v);
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

/** CloudFormation は数値の文字列を数値にして送る。 */
function num(v: unknown, where: string): number {
  noIntrinsic(v, where);
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  noIntrinsic(v, where);
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

/** オブジェクトそのものが組み込み関数でないことだけを見る（中の値は項目ごとに読む）。 */
function obj(v: unknown, where: string): Record<string, any> {
  const n = intrinsicName(v);
  if (n) throw new MapperError(`${where}: intrinsic ${n} is not supported`);
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function list(v: unknown, where: string): unknown[] {
  const n = intrinsicName(v);
  if (n) throw new MapperError(`${where}: intrinsic ${n} is not supported`);
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v;
}

function tags(v: unknown, where: string): { Key: string; Value: string }[] {
  return list(v, where).map((e, i) => {
    const o = obj(e, `${where}[${i}]`);
    only(o, ['Key', 'Value'], `${where}[${i}]`);
    if (o.Key === undefined || o.Value === undefined) throw new MapperError(`${where}[${i}]: Key and Value are required by the schema`);
    return { Key: str(o.Key, `${where}[${i}].Key`), Value: str(o.Value, `${where}[${i}].Value`) };
  });
}

// ---------------------------------------------------------------- mapper

export interface Ref { readonly __ref: string }
export const isRef = (v: unknown): v is Ref => isObj(v) && typeof v.__ref === 'string' && Object.keys(v).length === 1;

/**
 * ARN を取る項目: 素の文字列か、テンプレート内の want 種類のリソースへの Ref / GetAtt。
 * ほかのリソースや未知の論理 ID への参照は MapperError。
 */
function arnOrRef(v: unknown, resources: Record<string, any>, want: Kind, where: string): string | Ref {
  const n = intrinsicName(v);
  if (!n) return str(v, where);
  let target: string | undefined;
  if (n === 'Ref' && typeof (v as any).Ref === 'string') target = (v as any).Ref;
  if (n === 'Fn::GetAtt') {
    const g = (v as any)['Fn::GetAtt'];
    const [id, attr] = Array.isArray(g) ? g : typeof g === 'string' ? g.split('.') : [];
    if (attr === ARN_ATTR[want]) target = id;
  }
  if (target === undefined || KIND_OF[resources[target]?.Type] !== want) {
    throw new MapperError(`${where}: ${n} to something other than a ${want} of the template: ${JSON.stringify(v)}`);
  }
  return { __ref: target };
}

export interface GaCall {
  readonly id: string;
  readonly kind: Kind;
  readonly input: Record<string, any>;
  /** アクセラレーターの UpdateAcceleratorAttributes（FlowLogs* があるときだけ）。 */
  readonly attributes?: Record<string, any>;
}

export function mapAccelerator(p: Record<string, any>, resources: Record<string, any>, where: string): { input: Record<string, any>; attributes?: Record<string, any> } {
  const RO = ['AcceleratorArn', 'DnsName', 'Ipv4Addresses', 'Ipv6Addresses', 'DualStackDnsName'];
  const ro = Object.keys(p).filter((k) => RO.includes(k));
  if (ro.length) throw new MapperError(`${where}: read-only properties ${ro.join(', ')}`);
  only(p, ['Name', 'IpAddressType', 'IpAddresses', 'Enabled', 'Tags', 'FlowLogsEnabled', 'FlowLogsS3Bucket', 'FlowLogsS3Prefix'], where);
  if (p.Name === undefined) throw new MapperError(`${where}.Name: missing (required by the schema)`);
  const input: Record<string, any> = { Name: str(p.Name, `${where}.Name`) };
  if (p.IpAddressType !== undefined) input.IpAddressType = str(p.IpAddressType, `${where}.IpAddressType`);
  if (p.IpAddresses !== undefined) input.IpAddresses = list(p.IpAddresses, `${where}.IpAddresses`).map((x, i) => str(x, `${where}.IpAddresses[${i}]`));
  if (p.Enabled !== undefined) input.Enabled = bool(p.Enabled, `${where}.Enabled`);
  if (p.Tags !== undefined) input.Tags = tags(p.Tags, `${where}.Tags`);
  let attributes: Record<string, any> | undefined;
  if (p.FlowLogsEnabled !== undefined || p.FlowLogsS3Bucket !== undefined || p.FlowLogsS3Prefix !== undefined) {
    attributes = {};
    if (p.FlowLogsEnabled !== undefined) attributes.FlowLogsEnabled = bool(p.FlowLogsEnabled, `${where}.FlowLogsEnabled`);
    if (p.FlowLogsS3Bucket !== undefined) {
      const b = p.FlowLogsS3Bucket;
      const n = intrinsicName(b);
      if (n === 'Ref' && SCAFFOLD.has(resources[(b as any).Ref]?.Type)) attributes.FlowLogsS3Bucket = BUCKET_STANDIN;
      else attributes.FlowLogsS3Bucket = str(b, `${where}.FlowLogsS3Bucket`);
    }
    if (p.FlowLogsS3Prefix !== undefined) attributes.FlowLogsS3Prefix = str(p.FlowLogsS3Prefix, `${where}.FlowLogsS3Prefix`);
  }
  return { input, ...(attributes ? { attributes } : {}) };
}

export function mapListener(p: Record<string, any>, resources: Record<string, any>, where: string): Record<string, any> {
  if (p.ListenerArn !== undefined) throw new MapperError(`${where}: read-only property ListenerArn`);
  only(p, ['AcceleratorArn', 'PortRanges', 'Protocol', 'ClientAffinity'], where);
  for (const k of ['AcceleratorArn', 'PortRanges', 'Protocol']) if (p[k] === undefined) throw new MapperError(`${where}.${k}: missing (required by the schema)`);
  const out: Record<string, any> = {
    AcceleratorArn: arnOrRef(p.AcceleratorArn, resources, 'accelerator', `${where}.AcceleratorArn`),
    PortRanges: list(p.PortRanges, `${where}.PortRanges`).map((r, i) => {
      const w = `${where}.PortRanges[${i}]`;
      const o = obj(r, w);
      only(o, ['FromPort', 'ToPort'], w);
      if (o.FromPort === undefined || o.ToPort === undefined) throw new MapperError(`${w}: FromPort and ToPort are required by the schema`);
      return { FromPort: num(o.FromPort, `${w}.FromPort`), ToPort: num(o.ToPort, `${w}.ToPort`) };
    }),
    Protocol: str(p.Protocol, `${where}.Protocol`),
  };
  if (p.ClientAffinity !== undefined) out.ClientAffinity = str(p.ClientAffinity, `${where}.ClientAffinity`);
  return out;
}

export function mapEndpointGroup(p: Record<string, any>, resources: Record<string, any>, where: string): Record<string, any> {
  if (p.EndpointGroupArn !== undefined) throw new MapperError(`${where}: read-only property EndpointGroupArn`);
  only(p, ['ListenerArn', 'EndpointGroupRegion', 'EndpointConfigurations', 'TrafficDialPercentage', 'HealthCheckPort', 'HealthCheckProtocol',
    'HealthCheckPath', 'HealthCheckIntervalSeconds', 'ThresholdCount', 'PortOverrides'], where);
  for (const k of ['ListenerArn', 'EndpointGroupRegion']) if (p[k] === undefined) throw new MapperError(`${where}.${k}: missing (required by the schema)`);
  const out: Record<string, any> = {
    ListenerArn: arnOrRef(p.ListenerArn, resources, 'listener', `${where}.ListenerArn`),
    EndpointGroupRegion: str(p.EndpointGroupRegion, `${where}.EndpointGroupRegion`),
  };
  if (p.EndpointConfigurations !== undefined) {
    out.EndpointConfigurations = list(p.EndpointConfigurations, `${where}.EndpointConfigurations`).map((e, i) => {
      const w = `${where}.EndpointConfigurations[${i}]`;
      const o = obj(e, w);
      only(o, ['EndpointId', 'AttachmentArn', 'Weight', 'ClientIPPreservationEnabled'], w);
      if (o.EndpointId === undefined) throw new MapperError(`${w}.EndpointId: missing (required by the schema)`);
      const c: Record<string, any> = { EndpointId: str(o.EndpointId, `${w}.EndpointId`) };
      if (o.AttachmentArn !== undefined) c.AttachmentArn = arnOrRef(o.AttachmentArn, resources, 'attachment', `${w}.AttachmentArn`);
      if (o.Weight !== undefined) c.Weight = num(o.Weight, `${w}.Weight`);
      if (o.ClientIPPreservationEnabled !== undefined) c.ClientIPPreservationEnabled = bool(o.ClientIPPreservationEnabled, `${w}.ClientIPPreservationEnabled`);
      return c;
    });
  }
  for (const k of ['TrafficDialPercentage', 'HealthCheckPort', 'HealthCheckIntervalSeconds', 'ThresholdCount']) if (p[k] !== undefined) out[k] = num(p[k], `${where}.${k}`);
  for (const k of ['HealthCheckProtocol', 'HealthCheckPath']) if (p[k] !== undefined) out[k] = str(p[k], `${where}.${k}`);
  if (p.PortOverrides !== undefined) {
    out.PortOverrides = list(p.PortOverrides, `${where}.PortOverrides`).map((x, i) => {
      const w = `${where}.PortOverrides[${i}]`;
      const o = obj(x, w);
      only(o, ['ListenerPort', 'EndpointPort'], w);
      if (o.ListenerPort === undefined || o.EndpointPort === undefined) throw new MapperError(`${w}: ListenerPort and EndpointPort are required by the schema`);
      return { ListenerPort: num(o.ListenerPort, `${w}.ListenerPort`), EndpointPort: num(o.EndpointPort, `${w}.EndpointPort`) };
    });
  }
  return out;
}

export function mapAttachment(p: Record<string, any>, where: string): Record<string, any> {
  if (p.AttachmentArn !== undefined) throw new MapperError(`${where}: read-only property AttachmentArn`);
  only(p, ['Name', 'Principals', 'Resources', 'Tags'], where);
  if (p.Name === undefined) throw new MapperError(`${where}.Name: missing (required by the schema)`);
  const out: Record<string, any> = { Name: str(p.Name, `${where}.Name`) };
  if (p.Principals !== undefined) out.Principals = list(p.Principals, `${where}.Principals`).map((x, i) => str(x, `${where}.Principals[${i}]`));
  if (p.Resources !== undefined) {
    out.Resources = list(p.Resources, `${where}.Resources`).map((x, i) => {
      const w = `${where}.Resources[${i}]`;
      const o = obj(x, w);
      only(o, ['EndpointId', 'Cidr', 'Region'], w);
      const r: Record<string, any> = {};
      for (const k of ['EndpointId', 'Cidr', 'Region']) if (o[k] !== undefined) r[k] = str(o[k], `${w}.${k}`);
      return r;
    });
  }
  if (p.Tags !== undefined) out.Tags = tags(p.Tags, `${where}.Tags`);
  return out;
}

export function targetsOf(template: any): string[] {
  const rs: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const others = Object.keys(rs).filter((k) => KIND_OF[rs[k]?.Type] === undefined && !SCAFFOLD.has(rs[k]?.Type));
  if (others.length) throw new MapperError(`resources other than Global Accelerator: ${others.map((k) => `${k} (${rs[k]?.Type})`).join(', ')}`);
  const ids = Object.keys(rs).filter((k) => KIND_OF[rs[k]?.Type] !== undefined).sort();
  if (!ids.length) throw new MapperError('no Global Accelerator resource in the template');
  return ids;
}

export function toApiInput(template: any): GaCall[] {
  const rs: Record<string, any> = template.Resources;
  for (const [id, res] of Object.entries(rs)) {
    // 流すログの送り先のバケットは名前の代役にするだけなので、プロパティを持つものは写せない
    if (SCAFFOLD.has(res?.Type)) {
      only(res, ['Type', 'DeletionPolicy', 'UpdateReplacePolicy'], id);
    }
  }
  const calls: GaCall[] = [];
  for (const id of targetsOf(template)) {
    const res = rs[id];
    only(res, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy', 'Metadata'], id);
    const where = `${id}.Properties`;
    const props = res.Properties === undefined ? {} : obj(res.Properties, where);
    const kind = KIND_OF[res.Type];
    if (kind === 'accelerator') calls.push({ id, kind, ...mapAccelerator(props, rs, where) });
    else if (kind === 'listener') calls.push({ id, kind, input: mapListener(props, rs, where) });
    else if (kind === 'group') calls.push({ id, kind, input: mapEndpointGroup(props, rs, where) });
    else calls.push({ id, kind, input: mapAttachment(props, where) });
  }
  return calls.sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, GlobalAcceleratorClient>();
function ga(conn: EmulatorConnection): GlobalAcceleratorClient {
  let c = clients.get(conn);
  if (!c) {
    c = new GlobalAcceleratorClient({ ...clientConfig(conn), region: API_REGION });
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

/** { __ref } の印を作った ARN に置き換える。 */
function bind(v: unknown, arns: Map<string, string>): any {
  if (isRef(v)) {
    const a = arns.get(v.__ref);
    if (a === undefined) throw new Error(`emulator-sweep: ${v.__ref} was not created before it was referenced`);
    return a;
  }
  if (Array.isArray(v)) return v.map((x) => bind(x, arns));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, bind(x, arns)]));
  return v;
}

/** タグは順序を問わず Key -> Value で比べる。 */
function tagMismatches(sent: { Key: string; Value: string }[] | undefined, got: any[] | undefined, at: string): string[] {
  if (sent === undefined) return [];
  const m = (l: any[]) => JSON.stringify(l.map((t) => [t.Key, t.Value]).sort());
  return m(sent) === m(got ?? []) ? [] : [`${at}Tags: submitted ${m(sent)} != returned ${m(got ?? [])}`];
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** 無効にしてから消す。リスナーが消え終わる前や無効化の反映前に断られたら少し待って繰り返す。 */
async function deleteAccelerator(c: GlobalAcceleratorClient, arn: string): Promise<void> {
  await c.send(new UpdateAcceleratorCommand({ AcceleratorArn: arn, Enabled: false })).catch(() => undefined);
  for (let i = 0; i < 10; i++) {
    try {
      await c.send(new DeleteAcceleratorCommand({ AcceleratorArn: arn }));
      return;
    } catch (e) {
      const se = serviceError(e);
      if (se?.code === 'AcceleratorNotFoundException') return;
      await sleep(200);
    }
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let calls: GaCall[];
  try {
    calls = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = ga(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const arns = new Map<string, string>();
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  try {
    for (const x of calls) {
      const at = `${x.id}.`;
      const input = bind(x.input, arns);
      let arn: string | undefined;
      try {
        if (x.kind === 'accelerator') {
          arn = (await c.send(new CreateAcceleratorCommand({ ...input, IdempotencyToken: randomUUID() }))).Accelerator?.AcceleratorArn;
          const a = arn!;
          cleanup.push(() => deleteAccelerator(c, a));
          arns.set(x.id, a);
          if (x.attributes) await c.send(new UpdateAcceleratorAttributesCommand({ AcceleratorArn: a, ...x.attributes }));
        } else if (x.kind === 'listener') {
          arn = (await c.send(new CreateListenerCommand({ ...input, IdempotencyToken: randomUUID() }))).Listener?.ListenerArn;
          const a = arn!;
          cleanup.push(() => c.send(new DeleteListenerCommand({ ListenerArn: a })));
          arns.set(x.id, a);
        } else if (x.kind === 'group') {
          arn = (await c.send(new CreateEndpointGroupCommand({ ...input, IdempotencyToken: randomUUID() }))).EndpointGroup?.EndpointGroupArn;
          const a = arn!;
          cleanup.push(() => c.send(new DeleteEndpointGroupCommand({ EndpointGroupArn: a })));
          arns.set(x.id, a);
        } else {
          arn = (await c.send(new CreateCrossAccountAttachmentCommand({ ...input, IdempotencyToken: randomUUID() }))).CrossAccountAttachment?.AttachmentArn;
          const a = arn!;
          cleanup.push(() => c.send(new DeleteCrossAccountAttachmentCommand({ AttachmentArn: a })));
          arns.set(x.id, a);
        }
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`create:${x.id}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${x.id}: ${se.message}` };
      }
      try {
        const { Tags: sentTags, ...rest } = input;
        let got: any;
        if (x.kind === 'accelerator') {
          got = (await c.send(new DescribeAcceleratorCommand({ AcceleratorArn: arn }))).Accelerator;
          // IpAddresses は IpSets の中に返る
          const { IpAddresses: ips, ...r2 } = rest;
          mismatches.push(...subsetMismatches(canonicalJson(r2), canonicalJson(got), at));
          if (ips !== undefined) {
            const back = (got?.IpSets ?? []).flatMap((s: any) => s.IpAddresses ?? []);
            for (const ip of ips) if (!back.includes(ip)) mismatches.push(`${at}IpAddresses: ${ip} not in returned IpSets`);
          }
          if (x.attributes) {
            const attrs = (await c.send(new DescribeAcceleratorAttributesCommand({ AcceleratorArn: arn }))).AcceleratorAttributes;
            mismatches.push(...subsetMismatches(canonicalJson(x.attributes), canonicalJson(attrs), at));
          }
        } else if (x.kind === 'listener') {
          got = (await c.send(new DescribeListenerCommand({ ListenerArn: arn }))).Listener;
          const { AcceleratorArn: _a, ...r2 } = rest;
          mismatches.push(...subsetMismatches(canonicalJson(r2), canonicalJson(got), at));
        } else if (x.kind === 'group') {
          got = (await c.send(new DescribeEndpointGroupCommand({ EndpointGroupArn: arn }))).EndpointGroup;
          const { ListenerArn: _l, EndpointConfigurations: ecs, ...r2 } = rest;
          mismatches.push(...subsetMismatches(canonicalJson(r2), canonicalJson(got), at));
          // EndpointDescriptions に返る（AttachmentArn は返らない）
          for (const [i, e] of ((ecs ?? []) as any[]).entries()) {
            const d = (got?.EndpointDescriptions ?? []).find((y: any) => y.EndpointId === e.EndpointId);
            if (!d) { mismatches.push(`${at}EndpointConfigurations[${i}]: not in EndpointDescriptions`); continue; }
            const { AttachmentArn: _x, ...e2 } = e;
            mismatches.push(...subsetMismatches(canonicalJson(e2), canonicalJson(d), `${at}EndpointConfigurations[${i}].`));
          }
        } else {
          got = (await c.send(new DescribeCrossAccountAttachmentCommand({ AttachmentArn: arn }))).CrossAccountAttachment;
          mismatches.push(...subsetMismatches(canonicalJson(rest), canonicalJson(got), at));
        }
        if (sentTags !== undefined) {
          const t = (await c.send(new ListTagsForResourceCommand({ ResourceArn: arn }))).Tags;
          mismatches.push(...tagMismatches(sentTags, t, at));
        }
      } catch (e) {
        return fail(`get:${x.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

const propsAt = (t: any, id: string): Record<string, any> => t.Resources[id].Properties ?? {};

function withProps(t: any, id: string, props: Record<string, any>): any {
  const n = clone(t);
  n.Resources[id].Properties = clone(props);
  return n;
}

/** Properties の中の葉と中間ノードのパス（削除の候補）。配列の要素も 1 つずつ。 */
function* nodes(v: unknown, at: (string | number)[] = []): Iterable<(string | number)[]> {
  if (intrinsicName(v)) return;
  if (Array.isArray(v)) {
    for (let i = 0; i < v.length; i++) { yield [...at, i]; yield* nodes(v[i], [...at, i]); }
    return;
  }
  if (!isObj(v)) return;
  for (const [k, x] of Object.entries(v)) {
    yield [...at, k];
    yield* nodes(x, [...at, k]);
  }
}

function deleteAt(props: Record<string, any>, at: (string | number)[]): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) o = o[k];
  const last = at[at.length - 1];
  if (Array.isArray(o) && typeof last === 'number') o.splice(last, 1);
  else delete o[last];
  return n;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const a = (n: number, ch = 'a') => ch.repeat(n);
const ELB = (n: string) => `arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/${n}/0123456789abcdef`;
const NLB = (n: string) => `arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/net/${n}/0123456789abcdef`;
const EIP = 'eipalloc-0123456789abcdef0';
const INSTANCE = 'i-0123456789abcdef0';

export const ACCEL_VALUES: Record<string, unknown[]> = {
  Name: ['', 'a', a(64), a(65), '-a', 'a-', 'a-b', 'a_b', 'a b', 'a.b', 'あ', '0'],
  IpAddressType: ['IPV4', 'DUAL_STACK'],
  IpAddresses: [[], ['192.0.2.1'], ['192.0.2.1', '192.0.2.2'], ['192.0.2.1', '192.0.2.1'], ['192.0.2.1', '192.0.2.2', '192.0.2.3'], ['not-an-ip'], ['2001:db8::1']],
  Enabled: [true, false, 'true'],
  Tags: [[], [{ Key: 'k', Value: 'v' }], [{ Key: 'k', Value: '' }], [{ Key: 'aws:x', Value: 'v' }], [{ Key: a(128), Value: 'v' }], [{ Key: a(129), Value: 'v' }],
    [{ Key: 'k', Value: a(256) }], [{ Key: 'k', Value: a(257) }], [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }],
    Array.from({ length: 50 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })), Array.from({ length: 51 }, (_, i) => ({ Key: `k${i}`, Value: 'v' }))],
};

export const FLOW_LOGS: Props[] = [
  { FlowLogsEnabled: false }, { FlowLogsEnabled: true }, { FlowLogsEnabled: true, FlowLogsS3Bucket: 'b' },
  { FlowLogsEnabled: true, FlowLogsS3Prefix: 'p/' }, { FlowLogsEnabled: true, FlowLogsS3Bucket: 'cdkpf-bucket', FlowLogsS3Prefix: 'p/' },
  { FlowLogsEnabled: true, FlowLogsS3Bucket: 'cdkpf-bucket', FlowLogsS3Prefix: '' }, { FlowLogsEnabled: true, FlowLogsS3Bucket: '', FlowLogsS3Prefix: 'p/' },
  { FlowLogsEnabled: false, FlowLogsS3Bucket: 'cdkpf-bucket' }, { FlowLogsEnabled: false, FlowLogsS3Prefix: 'p/' },
  { FlowLogsS3Bucket: 'cdkpf-bucket', FlowLogsS3Prefix: 'p/' }, { FlowLogsS3Bucket: 'cdkpf-bucket' },
  { FlowLogsEnabled: true, FlowLogsS3Bucket: 'Bad_Bucket', FlowLogsS3Prefix: 'p/' }, { FlowLogsEnabled: true, FlowLogsS3Bucket: 'arn:aws:s3:::cdkpf-bucket', FlowLogsS3Prefix: 'p/' },
  { FlowLogsEnabled: true, FlowLogsS3Bucket: 'cdkpf-bucket', FlowLogsS3Prefix: '/p' }, { FlowLogsEnabled: true, FlowLogsS3Bucket: 'cdkpf-bucket', FlowLogsS3Prefix: a(255) },
  { FlowLogsEnabled: true, FlowLogsS3Bucket: 'cdkpf-bucket', FlowLogsS3Prefix: a(256) }, { FlowLogsEnabled: true, FlowLogsS3Bucket: 'cdkpf-bucket', FlowLogsS3Prefix: 'AWSLogs/' },
];

const range = (f: number, t: number) => ({ FromPort: f, ToPort: t });
export const PORT_RANGES: unknown[] = [
  [], [range(80, 80)], [range(0, 0)], [range(1, 1)], [range(65535, 65535)], [range(1, 65535)], [range(81, 80)], [range(80, 81)],
  [range(80, 80), range(80, 80)], [range(80, 81), range(81, 82)], [range(80, 80), range(81, 81)], [range(80, 90), range(85, 85)],
  Array.from({ length: 10 }, (_, i) => range(100 + i, 100 + i)), Array.from({ length: 11 }, (_, i) => range(100 + i, 100 + i)),
  [range(80, 80), range(443, 443)], [range(22, 22)], [range(53, 53)], [range(1024, 1024)],
];

export const GROUP_VALUES: Record<string, unknown[]> = {
  EndpointGroupRegion: ['us-west-2', 'us-east-1', 'eu-west-1', 'ap-northeast-1', 'us-west-3', 'US-WEST-2', '', 'global', 'us-gov-west-1', 'cn-north-1', 'mx-central-1'],
  TrafficDialPercentage: [0, 1, 50.5, 100, 101, -1, '50'],
  HealthCheckPort: [0, 1, 80, 65535, 65536, -1],
  HealthCheckProtocol: ['TCP', 'HTTP', 'HTTPS'],
  HealthCheckPath: ['', '/', '/a', 'a', `/${a(254)}`, `/${a(255)}`, '/a b', '/a?b=c', '/%', '/ü'],
  HealthCheckIntervalSeconds: [9, 10, 11, 20, 29, 30, 31, '10'],
  ThresholdCount: [0, 1, 3, 10, 11, '3'],
};

export const ENDPOINTS: unknown[] = [
  [], [{ EndpointId: ELB('x') }], [{ EndpointId: ELB('x'), Weight: 0 }], [{ EndpointId: ELB('x'), Weight: 255 }], [{ EndpointId: ELB('x'), Weight: 256 }],
  [{ EndpointId: ELB('x'), Weight: -1 }], [{ EndpointId: ELB('x'), ClientIPPreservationEnabled: true }], [{ EndpointId: ELB('x'), ClientIPPreservationEnabled: false }],
  [{ EndpointId: NLB('x'), ClientIPPreservationEnabled: true }], [{ EndpointId: EIP }], [{ EndpointId: EIP, ClientIPPreservationEnabled: true }],
  [{ EndpointId: INSTANCE }], [{ EndpointId: INSTANCE, ClientIPPreservationEnabled: false }], [{ EndpointId: 'not-an-endpoint' }], [{ EndpointId: '' }],
  [{ EndpointId: ELB('x') }, { EndpointId: ELB('x') }], [{ EndpointId: ELB('x') }, { EndpointId: ELB('y') }],
  [{ EndpointId: ELB('x').replace('us-west-2', 'us-east-1') }], [{ EndpointId: ELB('x').replace('123456789012', '111111111111') }],
  [{ EndpointId: ELB('x'), AttachmentArn: 'arn:aws:globalaccelerator::123456789012:attachment/00000000-0000-0000-0000-000000000000' }],
  Array.from({ length: 10 }, (_, i) => ({ EndpointId: ELB(`e${i}`) })), Array.from({ length: 11 }, (_, i) => ({ EndpointId: ELB(`e${i}`) })),
  [{ EndpointId: '192.0.2.10' }], [{ EndpointId: 'cdkpf.example.com' }],
];

/** ListenerPort / EndpointPort の組。リスナーのポート範囲に対して読む。 */
function portOverrides(ranges: { FromPort: number; ToPort: number }[]): unknown[] {
  const r = ranges[0] ?? range(80, 80);
  const lo = r.FromPort;
  const hi = r.ToPort;
  const outside = Math.max(...ranges.map((x) => x.ToPort), 80) + 10;
  return [
    [], [{ ListenerPort: lo, EndpointPort: outside }], [{ ListenerPort: hi, EndpointPort: outside }], [{ ListenerPort: hi + 1, EndpointPort: outside }],
    [{ ListenerPort: lo - 1, EndpointPort: outside }], [{ ListenerPort: lo, EndpointPort: lo }], [{ ListenerPort: lo, EndpointPort: hi }],
    [{ ListenerPort: lo, EndpointPort: hi + 1 }], [{ ListenerPort: lo, EndpointPort: 0 }], [{ ListenerPort: lo, EndpointPort: 65535 }], [{ ListenerPort: lo, EndpointPort: 65536 }],
    [{ ListenerPort: lo, EndpointPort: outside }, { ListenerPort: lo, EndpointPort: outside + 1 }],
    [{ ListenerPort: lo, EndpointPort: outside }, { ListenerPort: hi, EndpointPort: outside }],
    Array.from({ length: 10 }, (_, i) => ({ ListenerPort: lo, EndpointPort: outside + i })),
    Array.from({ length: 11 }, (_, i) => ({ ListenerPort: lo, EndpointPort: outside + i })),
  ];
}

/** fail から pass への差分を 1 か所ずつ持ち込む（fail の違反を pass の中で 1 側面だけ）。 */
function* gFromFail(pass: Props, fail: Props): Gen {
  const leaves = (v: unknown, at: string[] = []): [string[], unknown][] => (isObj(v) && !intrinsicName(v) && Object.keys(v).length
    ? Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k])) : [[at, v]]);
  const get = (o: unknown, at: string[]) => at.reduce<any>((x, k) => (isObj(x) ? x[k] : undefined), o);
  for (const [at, v] of leaves(fail)) {
    if (!at.length || JSON.stringify(get(pass, at)) === JSON.stringify(v)) continue;
    const n = clone(pass);
    let o: any = n;
    for (const k of at.slice(0, -1)) { if (!isObj(o[k])) o[k] = {}; o = o[k]; }
    o[at[at.length - 1]] = clone(v);
    yield ['from-fail', n];
  }
  for (const [at] of leaves(pass)) if (at.length && get(fail, at) === undefined) yield ['from-fail-omission', deleteAt(pass, at)];
}

function* gOmission(base: Props): Gen {
  for (const at of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gAccelerator(base: Props): Gen {
  for (const [k, vs] of Object.entries(ACCEL_VALUES)) for (const v of vs) yield [k in base ? `value-${k}` : `added-${k}`, { ...clone(base), [k]: clone(v) }];
  // DUAL_STACK と IP アドレスの組
  for (const ips of [['192.0.2.1'], ['192.0.2.1', '2001:db8::1']]) yield ['dual-stack-ips', { ...clone(base), IpAddressType: 'DUAL_STACK', IpAddresses: ips }];
  const noFlow = Object.fromEntries(Object.entries(base).filter(([k]) => !k.startsWith('FlowLogs')));
  for (const f of FLOW_LOGS) yield ['flow-logs', { ...clone(noFlow), ...clone(f) }];
}

function* gListener(base: Props): Gen {
  for (const r of PORT_RANGES) yield ['port-ranges', { ...clone(base), PortRanges: clone(r) }];
  for (const p of ['TCP', 'UDP', 'tcp', 'HTTP']) yield ['protocol', { ...clone(base), Protocol: p }];
  for (const c of ['NONE', 'SOURCE_IP', 'source_ip']) yield ['client-affinity', { ...clone(base), ClientAffinity: c }];
  for (const p of ['TCP', 'UDP']) for (const c of ['NONE', 'SOURCE_IP']) yield ['protocol-affinity', { ...clone(base), Protocol: p, ClientAffinity: c }];
}

function* gGroup(base: Props, listenerRanges: { FromPort: number; ToPort: number }[]): Gen {
  for (const [k, vs] of Object.entries(GROUP_VALUES)) for (const v of vs) yield [k in base ? `value-${k}` : `added-${k}`, { ...clone(base), [k]: clone(v) }];
  // 健全性チェックの組み合わせ（プロトコルとパス、ポート）
  for (const proto of ['TCP', 'HTTP', 'HTTPS']) {
    for (const path of [undefined, '/', '/health', '']) {
      const n: Props = { ...clone(base), HealthCheckProtocol: proto };
      if (path === undefined) delete n.HealthCheckPath; else n.HealthCheckPath = path;
      yield ['health-check-combo', n];
    }
    yield ['health-check-port', { ...clone(base), HealthCheckProtocol: proto, HealthCheckPort: 443 }];
  }
  for (const e of ENDPOINTS) yield ['endpoints', { ...clone(base), EndpointConfigurations: clone(e) }];
  for (const o of portOverrides(listenerRanges)) yield ['port-overrides', { ...clone(base), PortOverrides: clone(o) }];
}

/** テンプレート中のリスナーのポート範囲（素の数値だけ）。 */
function rangesOf(t: any, listenerRef: unknown): { FromPort: number; ToPort: number }[] {
  const id = isObj(listenerRef) && typeof listenerRef.Ref === 'string' ? listenerRef.Ref : undefined;
  const rs = id ? t.Resources?.[id]?.Properties?.PortRanges : undefined;
  if (!Array.isArray(rs)) return [range(80, 80)];
  return rs.filter((r: any) => typeof r?.FromPort === 'number' && typeof r?.ToPort === 'number');
}

/** 2 つ目の同種リソース（重なり・同じリージョン・同じ名前）を足す。 */
function* gSecond(t: any, id: string): Iterable<Mutant> {
  const res = t.Resources[id];
  const kind = KIND_OF[res.Type];
  const twin = (props: Props) => { const n = clone(t); n.Resources[`${id}Twin`] = { Type: res.Type, Properties: props }; return n; };
  const p = clone(res.Properties ?? {});
  if (kind === 'accelerator') {
    yield ['second-same-name', twin(p)];
  } else if (kind === 'listener') {
    yield ['second-same-ranges', twin(p)];
    const rs = rangesOf(t, { Ref: id });
    const top = Math.max(...rs.map((r) => r.ToPort), 80);
    const bottom = Math.min(...rs.map((r) => r.FromPort), 80);
    for (const r of [range(top, top), range(top + 1, top + 1), range(bottom - 1, bottom), range(bottom - 1, bottom - 1), range(bottom, top)]) {
      yield ['second-ranges', twin({ ...p, PortRanges: [r] })];
      yield ['second-ranges-udp', twin({ ...p, Protocol: p.Protocol === 'UDP' ? 'TCP' : 'UDP', PortRanges: [r] })];
    }
  } else if (kind === 'group') {
    yield ['second-same-region', twin(p)];
    for (const r of ['us-east-1', 'eu-west-1']) yield ['second-other-region', twin({ ...p, EndpointGroupRegion: r, PortOverrides: undefined })];
  } else if (kind === 'attachment') {
    yield ['second-same-name', twin(p)];
  }
}

export const ATTACHMENT_VALUES: Record<string, unknown[]> = {
  Name: ['', 'a', a(64), a(65), 'a b', 'a_b'],
  Principals: [[], ['123456789012'], ['111111111111'], ['12345'], ['arn:aws:globalaccelerator::111111111111:accelerator/x'], ['not-a-principal'],
    ['111111111111', '111111111111']],
  Resources: [[], [{ EndpointId: ELB('x') }], [{ EndpointId: ELB('x'), Region: 'us-west-2' }], [{ Cidr: '203.0.113.0/24' }], [{ Cidr: '203.0.113.0/25' }],
    [{ Cidr: '10.0.0.0/24' }], [{ Cidr: 'bogus' }], [{ EndpointId: ELB('x'), Cidr: '203.0.113.0/24' }], [{}], [{ Region: 'us-west-2' }]],
};

function* gAttachment(base: Props): Gen {
  for (const [k, vs] of Object.entries(ATTACHMENT_VALUES)) for (const v of vs) yield [k in base ? `value-${k}` : `added-${k}`, { ...clone(base), [k]: clone(v) }];
}

/** 最小のアタッチメントを足して、エンドポイントの AttachmentArn をそれに向ける。 */
function* gWithAttachment(t: any, id: string): Iterable<Mutant> {
  const p = propsAt(t, id);
  const n = clone(t);
  n.Resources.Attach = { Type: `${NS}CrossAccountAttachment`, Properties: { Name: 'cdkpf-ga-attach', Principals: ['111111111111'], Resources: [{ EndpointId: ELB('x') }] } };
  n.Resources[id].Properties = { ...clone(p), EndpointConfigurations: [{ EndpointId: ELB('x'), AttachmentArn: { Ref: 'Attach' } }] };
  yield ['with-attachment', n];
}

// ---------------------------------------------------------------- known gaps

export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const globalaccelerator: ApiFamily = {
  name: 'globalaccelerator',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-ga-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = Object.keys(pass?.Resources ?? {}).filter((x) => KIND_OF[pass.Resources[x]?.Type] !== undefined).sort();
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (ft && ft.Type === pass.Resources[id].Type) for (const [k, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [k, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const [k, p] of gOmission(base)) yield [k, withProps(pass, id, p)];
      const g = kind === 'accelerator' ? gAccelerator(base)
        : kind === 'listener' ? gListener(base)
          : kind === 'group' ? gGroup(base, rangesOf(pass, base.ListenerArn))
            : gAttachment(base);
      for (const [k, p] of g) yield [k, withProps(pass, id, p)];
      yield* gSecond(pass, id);
      if (kind === 'group') yield* gWithAttachment(pass, id);
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    let ids: string[];
    try { ids = targetsOf(template); } catch { return; }
    for (const id of ids) {
      const props = propsAt(template, id);
      for (const at of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
