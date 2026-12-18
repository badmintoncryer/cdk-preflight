/**
 * emulator-sweep の Amazon EventBridge Schemas ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの EventSchemas リソースを API で作る（種類の順、同じ種類は論理 ID 順）:
 *   AWS::Events::EventBus              -> CreateEventBus（Discoverer の SourceArn に要る前提。Name / Description だけ）
 *   AWS::EventSchemas::Registry        -> CreateRegistry（RegistryName / Description、Tags はリスト -> マップ）
 *   AWS::EventSchemas::Schema          -> CreateSchema（RegistryName / SchemaName / Type / Content / Description / Tags）
 *   AWS::EventSchemas::RegistryPolicy  -> PutResourcePolicy（Policy はオブジェクト -> JSON 文字列）
 *   AWS::EventSchemas::Discoverer      -> CreateDiscoverer（SourceArn / Description / CrossAccount / Tags）
 * 受理されたら DescribeRegistry / DescribeSchema / GetResourcePolicy / DescribeDiscoverer で往復を確かめ、作ったものを
 * 逆順に消す（スキーマが残るとレジストリは消せない。エミュレータで実測）。
 *
 * マッパーは手書き（レジストリスキーマは 4 つとも型しか持たない。2026-12-17 の CloudFormationSchema.zip）。読み取り専用の項目
 * （RegistryArn、SchemaArn、SchemaVersion、LastModified、VersionCreatedDate、DiscovererArn、DiscovererId、State、Id、
 * RevisionId）とスキーマに無い項目は MapperError。RegistryName / SchemaName が無ければ CloudFormation と同じく名前を作る
 * （決定的な cdkpf-<論理 ID>）。Tags のリストで同じ Key が 2 度出るものは API のマップで表せないので MapperError。
 *
 * 組み込み関数: Ref / Fn::GetAtt（テンプレートの EventSchemas リソースとイベントバス）、Fn::Sub の文字列形、Fn::Join を解く。
 * 擬似パラメータとテンプレートの自アカウント 123456789012 はエミュレータのアカウント 000000000000 に読み替える。
 * 名前: レジストリ名・スキーマ名は呼び出しのたびに消すのでテンプレートの名前をそのまま送る（名前の書式の検査を残すため）。
 * ディスカバラーの ID はエミュレータがバス名だけから作る（events-event-bus-default。リージョンを見ない）ので、別リージョンの
 * 同名バスも同じ ID になる。呼び出しのたびに消すのでぶつからない。
 */
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateEventBusCommand, DeleteEventBusCommand, EventBridgeClient } from '@aws-sdk/client-eventbridge';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateDiscovererCommand, CreateRegistryCommand, CreateSchemaCommand, DeleteDiscovererCommand, DeleteRegistryCommand,
  DeleteResourcePolicyCommand, DeleteSchemaCommand, DescribeDiscovererCommand, DescribeRegistryCommand, DescribeSchemaCommand,
  GetResourcePolicyCommand, PutResourcePolicyCommand, SchemasClient,
} from '@aws-sdk/client-schemas';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::EventSchemas::';
export const BUS = 'AWS::Events::EventBus';
export const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const TEMPLATE_ACCOUNT = '123456789012';

export type Kind = 'bus' | 'registry' | 'schema' | 'policy' | 'discoverer';
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [BUS]: 'bus',
  [`${NS}Registry`]: 'registry',
  [`${NS}Schema`]: 'schema',
  [`${NS}RegistryPolicy`]: 'policy',
  [`${NS}Discoverer`]: 'discoverer',
};
const ORDER: readonly Kind[] = ['bus', 'registry', 'schema', 'policy', 'discoverer'];
const SCHEMA_KINDS: readonly Kind[] = ['registry', 'schema', 'policy', 'discoverer'];

const PSEUDO: Readonly<Record<string, string>> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf-emu',
};

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const localize = (s: string): string => s.split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);

// ---------------------------------------------------------------- mapper

export interface SchemasCall {
  readonly id: string;
  readonly kind: Kind;
  readonly input: Record<string, any>;
}

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

export class Mapper {
  readonly resources: Record<string, any>;

  constructor(template: any) {
    this.resources = isObj(template?.Resources) ? template.Resources : {};
    const ids = Object.keys(this.resources);
    if (!ids.some((id) => SCHEMA_KINDS.includes(KIND_OF[this.resources[id]?.Type]))) throw new MapperError('no EventSchemas resource in the template');
    for (const id of ids.sort()) {
      const res = this.resources[id];
      if (!isObj(res)) throw new MapperError(`${id}: not an object`);
      if (KIND_OF[res.Type] === undefined) throw new MapperError(`${id}: resource type ${String(res.Type)} is not mapped`);
      only(res, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy', 'Metadata'], id);
      if (res.Properties !== undefined && !isObj(res.Properties)) throw new MapperError(`${id}.Properties: not an object`);
    }
  }

  private props(id: string): Record<string, any> { return this.resources[id].Properties ?? {}; }

  /** 名前のプロパティ。無ければ CloudFormation と同じく作る（決定的な cdkpf-<論理 ID>）。 */
  nameOf(id: string): string {
    const kind = KIND_OF[this.resources[id].Type];
    const key = kind === 'bus' ? 'Name' : kind === 'registry' ? 'RegistryName' : kind === 'schema' ? 'SchemaName' : undefined;
    if (key === undefined) throw new MapperError(`${id}: has no name`);
    const v = this.props(id)[key];
    return v === undefined ? `cdkpf-${id}` : this.str(v, `${id}.Properties.${key}`);
  }

  private attr(id: string, attr: string | undefined, where: string): string {
    const res = this.resources[id];
    if (!isObj(res)) throw new MapperError(`${where}: ${id} is not a resource of the template`);
    const kind = KIND_OF[res.Type];
    const p = this.props(id);
    let table: Record<string, () => string>;
    if (kind === 'bus') {
      const arn = () => `arn:aws:events:${REGION}:${EMULATOR_ACCOUNT}:event-bus/${this.nameOf(id)}`;
      table = { '': () => this.nameOf(id), 'Name': () => this.nameOf(id), 'Arn': arn };
    } else if (kind === 'registry') {
      const arn = () => `arn:aws:schemas:${REGION}:${EMULATOR_ACCOUNT}:registry/${this.nameOf(id)}`;
      table = { '': arn, 'RegistryArn': arn, 'RegistryName': () => this.nameOf(id) };
    } else if (kind === 'schema') {
      const reg = () => this.str(p.RegistryName, `${id}.Properties.RegistryName`);
      const arn = () => `arn:aws:schemas:${REGION}:${EMULATOR_ACCOUNT}:schema/${reg()}/${this.nameOf(id)}`;
      table = { '': arn, 'SchemaArn': arn, 'SchemaName': () => this.nameOf(id), 'SchemaVersion': () => '1' };
    } else {
      table = {};
    }
    const f = table[attr ?? ''];
    if (!f) throw new MapperError(`${where}: ${attr === undefined ? 'Ref' : `attribute ${attr}`} of ${id} (${res.Type}) is not mapped`);
    return f();
  }

  /** 組み込み関数なら解いた文字列、そうでなければ undefined。 */
  private intrinsic(v: Record<string, any>, where: string): string | undefined {
    const keys = Object.keys(v);
    if (keys.length !== 1) {
      if (keys.some((k) => k === 'Ref' || k.startsWith('Fn::'))) throw new MapperError(`${where}: malformed intrinsic`);
      return undefined;
    }
    const [k] = keys;
    const x = v[k];
    const pseudo = (n: string) => {
      const r = PSEUDO[n];
      if (r === undefined) throw new MapperError(`${where}: pseudo parameter ${n} is not mapped`);
      return r;
    };
    if (k === 'Ref') {
      if (typeof x !== 'string') throw new MapperError(`${where}: Ref to a non-string`);
      return x.startsWith('AWS::') ? pseudo(x) : this.attr(x, undefined, where);
    }
    if (k === 'Fn::GetAtt') {
      const [id, a] = Array.isArray(x) ? x : typeof x === 'string' ? x.split('.') : [];
      if (typeof id !== 'string' || typeof a !== 'string') throw new MapperError(`${where}: malformed Fn::GetAtt`);
      return this.attr(id, a, where);
    }
    if (k === 'Fn::Sub') {
      if (typeof x !== 'string') throw new MapperError(`${where}: Fn::Sub with a variable map is not mapped`);
      return localize(x.replace(/\$\{([^}!][^}]*)\}/g, (_m, name: string) => {
        if (name.startsWith('AWS::')) return pseudo(name);
        const [id, a] = name.split('.');
        return this.attr(id, a, where);
      }));
    }
    if (k === 'Fn::Join') {
      if (!Array.isArray(x) || x.length !== 2 || typeof x[0] !== 'string' || !Array.isArray(x[1])) throw new MapperError(`${where}: malformed Fn::Join`);
      return x[1].map((q: unknown, i: number) => this.str(q, `${where}[${i}]`)).join(x[0]);
    }
    if (k.startsWith('Fn::') || k === 'Condition') throw new MapperError(`${where}: intrinsic ${k} is not mapped`);
    return undefined;
  }

  str(v: unknown, where: string): string {
    if (typeof v === 'string') return localize(v);
    if (typeof v === 'number') return String(v);
    if (isObj(v)) {
      const r = this.intrinsic(v, where);
      if (r !== undefined) return r;
    }
    throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
  }

  bool(v: unknown, where: string): boolean {
    if (typeof v === 'boolean') return v;
    if (v === 'true' || v === 'false') return v === 'true';
    throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
  }

  /** 任意の JSON。値の位置の組み込み関数だけ解く。 */
  json(v: unknown, where: string): unknown {
    if (v === null || typeof v === 'number' || typeof v === 'boolean') return v;
    if (typeof v === 'string') return localize(v);
    if (Array.isArray(v)) return v.map((x, i) => this.json(x, `${where}[${i}]`));
    if (isObj(v)) {
      const r = this.intrinsic(v, where);
      if (r !== undefined) return r;
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.json(x, `${where}.${k}`)]));
    }
    throw new MapperError(`${where}: not JSON: ${String(v)}`);
  }

  /** CloudFormation の Tags（Key/Value のリスト）-> API のマップ。 */
  tags(v: unknown, where: string): Record<string, string> {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    const out: Record<string, string> = {};
    v.forEach((e, i) => {
      const w = `${where}[${i}]`;
      if (!isObj(e)) throw new MapperError(`${w}: not an object`);
      only(e, ['Key', 'Value'], w);
      if (e.Key === undefined || e.Value === undefined) throw new MapperError(`${w}: Key and Value are required by the schema`);
      const k = this.str(e.Key, `${w}.Key`);
      if (k in out) throw new MapperError(`${w}.Key: duplicate key ${JSON.stringify(k)} cannot be expressed as the API's tag map`);
      out[k] = this.str(e.Value, `${w}.Value`);
    });
    return out;
  }

  call(id: string): SchemasCall {
    const kind = KIND_OF[this.resources[id].Type];
    const where = `${id}.Properties`;
    const p = this.props(id);
    const input: Record<string, any> = {};
    const opt = (k: string) => { if (p[k] !== undefined) input[k] = this.str(p[k], `${where}.${k}`); };
    if (kind === 'bus') {
      only(p, ['Name', 'Description'], where);
      input.Name = this.nameOf(id);
      opt('Description');
    } else if (kind === 'registry') {
      only(p, ['RegistryName', 'Description', 'Tags'], where);
      input.RegistryName = this.nameOf(id);
      opt('Description');
      if (p.Tags !== undefined) input.Tags = this.tags(p.Tags, `${where}.Tags`);
    } else if (kind === 'schema') {
      only(p, ['RegistryName', 'SchemaName', 'Type', 'Content', 'Description', 'Tags'], where);
      for (const k of ['RegistryName', 'Type', 'Content']) if (p[k] === undefined) throw new MapperError(`${where}.${k}: missing (required by the schema)`);
      input.RegistryName = this.str(p.RegistryName, `${where}.RegistryName`);
      input.SchemaName = this.nameOf(id);
      input.Type = this.str(p.Type, `${where}.Type`);
      if (typeof p.Content !== 'string') throw new MapperError(`${where}.Content: the schema types it as a string`);
      input.Content = p.Content;
      opt('Description');
      if (p.Tags !== undefined) input.Tags = this.tags(p.Tags, `${where}.Tags`);
    } else if (kind === 'policy') {
      only(p, ['RegistryName', 'Policy'], where);
      for (const k of ['RegistryName', 'Policy']) if (p[k] === undefined) throw new MapperError(`${where}.${k}: missing (required by the schema)`);
      if (!isObj(p.Policy)) throw new MapperError(`${where}.Policy: the schema types it as an object`);
      input.RegistryName = this.str(p.RegistryName, `${where}.RegistryName`);
      input.Policy = JSON.stringify(this.json(p.Policy, `${where}.Policy`));
    } else {
      only(p, ['SourceArn', 'Description', 'CrossAccount', 'Tags'], where);
      if (p.SourceArn === undefined) throw new MapperError(`${where}.SourceArn: missing (required by the schema)`);
      input.SourceArn = this.str(p.SourceArn, `${where}.SourceArn`);
      opt('Description');
      if (p.CrossAccount !== undefined) input.CrossAccount = this.bool(p.CrossAccount, `${where}.CrossAccount`);
      if (p.Tags !== undefined) input.Tags = this.tags(p.Tags, `${where}.Tags`);
    }
    return { id, kind, input };
  }
}

export function toApiInput(template: any): SchemasCall[] {
  const m = new Mapper(template);
  const calls = Object.keys(m.resources).sort().map((id) => m.call(id));
  return calls.sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly schemas: SchemasClient; readonly events: EventBridgeClient }
const clients = new WeakMap<EmulatorConnection, Clients>();
function cs(conn: EmulatorConnection): Clients {
  let c = clients.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const schemas = new SchemasClient(clientConfig(conn));
    const events = new EventBridgeClient(clientConfig(conn));
    localOnly(schemas, host);
    localOnly(events, host);
    c = { schemas, events };
    clients.set(conn, c);
  }
  return c;
}

/** 往復比較用: Tags は順序の無いマップ、Content は文字列のまま（サービスは書き換えない）。 */
export function view(x: SchemasCall): Record<string, any> {
  const v = clone(x.input);
  if (x.kind === 'schema' || x.kind === 'registry') delete v.RegistryName;
  if (x.kind === 'schema') delete v.SchemaName;
  if (x.kind === 'policy') { delete v.RegistryName; delete v.Policy; }
  return v;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let calls: SchemasCall[];
  try {
    calls = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = cs(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  try {
    for (const x of calls) {
      const at = `${x.id}.`;
      const i = x.input;
      let created: any;
      try {
        if (x.kind === 'bus') {
          await c.events.send(new CreateEventBusCommand(i as any));
          cleanup.push(() => c.events.send(new DeleteEventBusCommand({ Name: i.Name })));
          continue;
        } else if (x.kind === 'registry') {
          await c.schemas.send(new CreateRegistryCommand(i as any));
          cleanup.push(() => c.schemas.send(new DeleteRegistryCommand({ RegistryName: i.RegistryName })));
        } else if (x.kind === 'schema') {
          await c.schemas.send(new CreateSchemaCommand(i as any));
          cleanup.push(() => c.schemas.send(new DeleteSchemaCommand({ RegistryName: i.RegistryName, SchemaName: i.SchemaName })));
        } else if (x.kind === 'policy') {
          await c.schemas.send(new PutResourcePolicyCommand(i as any));
          cleanup.push(() => c.schemas.send(new DeleteResourcePolicyCommand({ RegistryName: i.RegistryName })));
        } else {
          created = await c.schemas.send(new CreateDiscovererCommand(i as any));
          const did = created?.DiscovererId;
          cleanup.push(() => c.schemas.send(new DeleteDiscovererCommand({ DiscovererId: did })));
        }
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`create:${x.id}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${x.id}: ${se.message}` };
      }
      try {
        if (x.kind === 'registry') {
          const got = await c.schemas.send(new DescribeRegistryCommand({ RegistryName: i.RegistryName }));
          mismatches.push(...subsetMismatches(canonicalJson(view(x)), canonicalJson(got), at));
        } else if (x.kind === 'schema') {
          const got = await c.schemas.send(new DescribeSchemaCommand({ RegistryName: i.RegistryName, SchemaName: i.SchemaName }));
          mismatches.push(...subsetMismatches(canonicalJson(view(x)), canonicalJson(got), at));
        } else if (x.kind === 'policy') {
          const got = await c.schemas.send(new GetResourcePolicyCommand({ RegistryName: i.RegistryName }));
          // SDK は Policy を String オブジェクト（LazyJsonString）で返す。素の文字列にしてから読む
          const raw: unknown = got.Policy;
          const doc = typeof raw === 'string' || raw instanceof String ? String(raw) : JSON.stringify(raw ?? null);
          if (JSON.stringify(canonicalJson(JSON.parse(i.Policy))) !== JSON.stringify(canonicalJson(JSON.parse(doc)))) mismatches.push(`${at}Policy: returned document differs`);
        } else if (x.kind === 'discoverer') {
          const got = await c.schemas.send(new DescribeDiscovererCommand({ DiscovererId: created?.DiscovererId }));
          mismatches.push(...subsetMismatches(canonicalJson(view(x)), canonicalJson(got), at));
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

/** Properties の中の葉と中間ノードのパス（削除の候補）。 */
function* nodes(v: unknown, at: string[] = []): Iterable<string[]> {
  if (!isObj(v)) return;
  for (const [k, x] of Object.entries(v)) {
    yield [...at, k];
    if (!/^(Ref|Fn::)/.test(k)) yield* nodes(x, [...at, k]);
  }
}

function deleteAt(props: Record<string, any>, at: string[]): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) o = o[k];
  delete o[at[at.length - 1]];
  return n;
}

function setAt(props: Record<string, any>, at: string[], value: unknown): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) { if (!isObj(o[k])) o[k] = {}; o = o[k]; }
  o[at[at.length - 1]] = clone(value);
  return n;
}

/** レジストリの名前を変え、同じ名前を書いているスキーマとポリシーも合わせる（参照を切らない）。 */
export function renameRegistry(t: any, id: string, name: unknown): any {
  const n = clone(t);
  const old = n.Resources[id].Properties?.RegistryName;
  n.Resources[id].Properties = { ...(n.Resources[id].Properties ?? {}), RegistryName: clone(name) };
  if (typeof old === 'string') {
    for (const [k, r] of Object.entries<any>(n.Resources)) {
      if (k !== id && (r.Type === `${NS}Schema` || r.Type === `${NS}RegistryPolicy`) && r.Properties?.RegistryName === old) r.Properties.RegistryName = clone(name);
    }
  }
  return n;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const a = (n: number, ch = 'a') => ch.repeat(n);

export const NAMES = ['', 'r', a(64), a(65), 'my name', 'n/1', 'n:1', 'n@1', 'n#1', 'n_1.x-y', 'N.1', 'aws.x', 'AWS.x', 'aws', 'awsx', 'aws-x',
  'discovered-schemas', 'aws.events', '-n', '.n', 'n.', '名前'];
export const SCHEMA_NAMES = [...NAMES, a(256), a(385), a(386), 'aws.partner@x', 'n@aws.x', 'x@y@z'];
export const DESCRIPTIONS: unknown[] = ['', 'd', a(256), a(257), 'line\nbreak', 'ü', a(1000)];
export const TAG_VALUES: unknown[] = [[], [{ Key: 'k', Value: 'v' }], [{ Key: 'k', Value: '' }], [{ Key: '', Value: 'v' }], [{ Key: 'aws:x', Value: 'v' }],
  [{ Key: a(128), Value: 'v' }], [{ Key: a(129), Value: 'v' }], [{ Key: 'k', Value: a(256) }], [{ Key: 'k', Value: a(257) }], [{ Key: 'k#', Value: 'v' }],
  Array.from({ length: 50 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })), Array.from({ length: 51 }, (_, i) => ({ Key: `k${i}`, Value: 'v' }))];

const OA = (over: Record<string, unknown> = {}, drop: string[] = []) => {
  const d: Record<string, unknown> = { openapi: '3.0.0', info: { version: '1.0.0', title: 't' }, paths: {}, components: { schemas: { E: { type: 'object' } } }, ...over };
  for (const k of drop) delete d[k];
  return JSON.stringify(d);
};
const D4 = (over: Record<string, unknown> = {}) => JSON.stringify({ $schema: 'http://json-schema.org/draft-04/schema#', type: 'object', properties: { a: { type: 'string' } }, ...over });
/** 文字数ちょうど n の OpenAPI 文書（description で埋める）。 */
const OA_LEN = (n: number) => { const base = OA({ info: { version: '1.0.0', title: 't', description: '' } }); return OA({ info: { version: '1.0.0', title: 't', description: a(n - base.length) } }); };
/** 文字数ちょうど n の JSON Schema 文書。 */
const D4_LEN = (n: number) => { const base = D4({ description: '' }); return D4({ description: a(n - base.length) }); };

export const OPENAPI_CONTENTS: string[] = [
  OA(), OA({ openapi: '3.0.3' }), OA({ openapi: '3.0.10' }), OA({ openapi: '3.0.1-rc' }), OA({ openapi: '3.1.0' }), OA({ openapi: '3.0' }), OA({ openapi: '3' }),
  OA({ openapi: '2.0' }), OA({ openapi: 3 }), OA({}, ['openapi']), OA({}, ['info']), OA({}, ['paths']), OA({}, ['components']),
  OA({ components: {} }), OA({ components: { schemas: {} } }), OA({ info: { title: 't' } }), OA({ info: { version: '1' } }), OA({ info: {} }),
  OA({ 'x-foo': 1 }), OA({ servers: [{ url: 'https://example.com' }] }), OA({ foo: 1 }), OA({ $schema: 'http://json-schema.org/draft-04/schema#' }),
  OA({ swagger: '2.0' }), OA({ components: { schemas: { E: { type: 'bogus' } } } }), OA({ components: { schemas: { E: { $ref: '#/components/schemas/Missing' } } } }),
  OA({ components: { schemas: { 'bad name': { type: 'object' } } } }), OA({ paths: { x: {} } }), OA({ paths: { '/x': { get: {} } } }),
  OA({ components: { schemas: { E: { type: 'object', 'x-amazon-events-source': 'aws.ec2' } } } }), OA({ info: { version: '1.0.0', title: '' } }),
  OA_LEN(100000), OA_LEN(100001), OA_LEN(400000),
  '{}', '[]', '""', 'null', '1', 'not json', '{"openapi": "3.0.0", ', '{"openapi":"3.0.0","openapi":"3.0.0"}', ' ', '',
];
export const DRAFT4_CONTENTS: string[] = [
  D4(), D4({ type: 'bogus' }), D4({ properties: [] }), D4({ $schema: 'http://json-schema.org/draft-07/schema#' }), D4({ $schema: 'bogus' }),
  JSON.stringify({ type: 'object' }), '{}', '[]', 'true', 'null', 'not json', D4({ required: [] }), D4({ required: 'a' }), D4({ definitions: { x: { $ref: '#/definitions/missing' } } }),
  D4({ $ref: '#/definitions/missing' }), D4({ openapi: '3.0.0' }), D4({ minLength: -1 }), D4({ id: 'not a uri' }), D4({ type: ['string', 'null'] }), D4({ 'x-foo': 1 }),
  D4_LEN(100000), D4_LEN(100001), OA(),
];
export const TYPES: unknown[] = ['OpenApi3', 'JSONSchemaDraft4', 'openapi3', 'OPENAPI3', 'JSONSchemaDraft7', 'JSONSchema', 'Bogus', ''];

const ACC = TEMPLATE_ACCOUNT;
export const SOURCE_ARNS: unknown[] = [
  `arn:aws:events:us-east-1:${ACC}:event-bus/default`, `arn:aws:events:us-west-2:${ACC}:event-bus/default`, `arn:aws:events:us-east-1:111111111111:event-bus/default`,
  `arn:aws:events:us-east-1:${ACC}:event-bus/cdkpf-missing`, `arn:aws:events:us-east-1:${ACC}:event-bus/aws.partner/example.com/1/x`,
  `arn:aws:sqs:us-east-1:${ACC}:Q`, `arn:aws:events:us-east-1:${ACC}:rule/r`, `arn:aws:events:us-east-1:${ACC}:archive/a`, `arn:aws-cn:events:us-east-1:${ACC}:event-bus/default`,
  `arn:aws:events:us-east-1:${ACC}:event-bus/`, `arn:aws:events:us-east-1:${ACC}:event-bus/${a(256)}`, 'default', '', 'not-an-arn', `arn:aws:events:us-east-1:${ACC}:event-bus/default/x`,
  { 'Fn::Sub': 'arn:aws:events:${AWS::Region}:${AWS::AccountId}:event-bus/default' },
];

function* gTags(base: Props): Gen {
  for (const t of TAG_VALUES) yield ['tags', { ...clone(base), Tags: clone(t) }];
}

function* gDescription(base: Props): Gen {
  for (const d of DESCRIPTIONS) yield ['description', { ...clone(base), Description: d }];
}

function* gSchema(base: Props): Gen {
  for (const n of SCHEMA_NAMES) yield ['schema-name', { ...clone(base), SchemaName: n }];
  for (const t of TYPES) yield ['type', { ...clone(base), Type: t }];
  for (const c of OPENAPI_CONTENTS) yield ['content-openapi', { ...clone(base), Type: 'OpenApi3', Content: c }];
  for (const c of DRAFT4_CONTENTS) yield ['content-draft4', { ...clone(base), Type: 'JSONSchemaDraft4', Content: c }];
  for (const r of ['cdkpf-no-such-registry', 'aws.events', 'discovered-schemas', '']) yield ['schema-registry', { ...clone(base), RegistryName: r }];
  yield* gDescription(base);
  yield* gTags(base);
}

function* gDiscoverer(base: Props): Gen {
  for (const s of SOURCE_ARNS) yield ['source-arn', { ...clone(base), SourceArn: clone(s) }];
  for (const v of [true, false, 'true', 'false']) yield ['cross-account', { ...clone(base), CrossAccount: v }];
  yield* gDescription(base);
  yield* gTags(base);
}

const POLICY_STATEMENT = (reg: unknown) => ({
  Sid: 's1', Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${ACC}:root` }, Action: 'schemas:DescribeSchema',
  Resource: typeof reg === 'string' ? `arn:aws:schemas:us-east-1:${ACC}:schema/${reg}*` : '*',
});

function* gPolicy(base: Props): Gen {
  const reg = base.RegistryName;
  const s = POLICY_STATEMENT(reg);
  const docs: unknown[] = [
    { Version: '2012-10-17', Statement: [s] }, { Statement: [s] }, { Version: '2008-10-17', Statement: [s] }, { Version: '2020-01-01', Statement: [s] }, { Version: '', Statement: [s] },
    { Version: '2012-10-17', Statement: [] }, { Version: '2012-10-17' }, { Version: '2012-10-17', Statement: s }, {},
    { Version: '2012-10-17', Statement: [{ ...s, Principal: '*' }] }, { Version: '2012-10-17', Statement: [{ ...s, Principal: { Service: 'events.amazonaws.com' } }] },
    { Version: '2012-10-17', Statement: [{ ...s, Principal: { AWS: '111111111111' } }] }, { Version: '2012-10-17', Statement: [{ ...s, Principal: { AWS: 'not-a-principal' } }] },
    { Version: '2012-10-17', Statement: [{ ...s, Action: 'schemas:*' }] }, { Version: '2012-10-17', Statement: [{ ...s, Action: 's3:GetObject' }] },
    { Version: '2012-10-17', Statement: [{ ...s, Action: 'schemas:Bogus' }] }, { Version: '2012-10-17', Statement: [{ ...s, Action: ['schemas:DescribeSchema', 'schemas:ListSchemas'] }] },
    { Version: '2012-10-17', Statement: [{ ...s, Effect: 'Deny' }] }, { Version: '2012-10-17', Statement: [{ ...s, Effect: 'allow' }] },
    { Version: '2012-10-17', Statement: [(({ Effect: _e, ...r }) => r)(s)] }, { Version: '2012-10-17', Statement: [(({ Principal: _p, ...r }) => r)(s)] },
    { Version: '2012-10-17', Statement: [(({ Action: _a, ...r }) => r)(s)] }, { Version: '2012-10-17', Statement: [(({ Resource: _r, ...r }) => r)(s)] },
    { Version: '2012-10-17', Statement: [(({ Sid: _s, ...r }) => r)(s)] }, { Version: '2012-10-17', Statement: [{ ...s, Sid: 'with space' }] },
    { Version: '2012-10-17', Statement: [{ ...s, Resource: '*' }] }, { Version: '2012-10-17', Statement: [{ ...s, Resource: `arn:aws:schemas:us-east-1:${ACC}:registry/other` }] },
    { Version: '2012-10-17', Statement: [{ ...s, Resource: 'arn:aws:s3:::b' }] }, { Version: '2012-10-17', Statement: [{ ...s, Resource: 'not-an-arn' }] },
    { Version: '2012-10-17', Statement: [{ ...s, Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-abc' } } }] },
    { Version: '2012-10-17', Statement: [{ ...s, Condition: { BogusOperator: { 'aws:x': 'y' } } }] },
    { Version: '2012-10-17', Statement: [{ ...s, NotAction: 's3:*', Action: undefined }] }, { Version: '2012-10-17', Statement: [{ ...s, Bogus: 1 }] },
    { Version: '2012-10-17', Id: 'p', Statement: [s] }, { Version: '2012-10-17', Statement: [s, { ...s, Sid: 's1' }] },
    { Version: '2012-10-17', Statement: [{ ...s, Pad: a(20000) }] },
  ];
  for (const d of docs) yield ['policy', { ...clone(base), Policy: JSON.parse(JSON.stringify(d)) }];
  for (const r of ['cdkpf-no-such-registry', '']) yield ['policy-registry', { ...clone(base), RegistryName: r }];
}

/** テンプレートに 2 つ目の同種リソース（同じ名前 / 別の名前）を足す。名前の一意性と件数の検査を見るため。 */
function* gSecond(t: any, id: string): Iterable<Mutant> {
  const res = t.Resources[id];
  const kind = KIND_OF[res.Type];
  const twin = (props: Props) => { const n = clone(t); n.Resources[`${id}Twin`] = { Type: res.Type, Properties: props }; return n; };
  const p = clone(res.Properties ?? {});
  if (kind === 'registry') {
    yield ['second-same-name', twin(p)];
    yield ['second-other-name', twin({ ...p, RegistryName: `${String(p.RegistryName ?? 'r').slice(0, 56)}-two` })];
  } else if (kind === 'schema') {
    yield ['second-same-name', twin(p)];
    yield ['second-other-name', twin({ ...p, SchemaName: `${String(p.SchemaName ?? 's')}-two` })];
    yield ['second-other-type', twin({ ...p, SchemaName: `${String(p.SchemaName ?? 's')}-d4`, Type: 'JSONSchemaDraft4', Content: D4() })];
  } else if (kind === 'policy') {
    yield ['second-policy', twin(p)];
  } else if (kind === 'discoverer') {
    yield ['second-same-source', twin(p)];
  }
}

/** ほかの種類の最小のリソースを足す（パック全体のルールにその種類の入力を見せる）。 */
function crossMutants(t: any, kind: Kind): Mutant[] {
  const out: Mutant[] = [];
  const add = (rs: Record<string, any>) => { const n = clone(t); Object.assign(n.Resources, rs); out.push(['cross-type', n]); };
  const reg = { Type: `${NS}Registry`, Properties: { RegistryName: 'cdkpf-cross-reg' } };
  if (kind !== 'registry') add({ CrossReg: reg });
  if (kind !== 'schema') add({ CrossReg: reg, CrossSch: { Type: `${NS}Schema`, DependsOn: 'CrossReg', Properties: { RegistryName: 'cdkpf-cross-reg', Type: 'JSONSchemaDraft4', Content: D4() } } });
  if (kind !== 'policy') {
    add({
      CrossReg: reg,
      CrossPol: { Type: `${NS}RegistryPolicy`, DependsOn: 'CrossReg', Properties: { RegistryName: 'cdkpf-cross-reg', Policy: { Version: '2012-10-17', Statement: [POLICY_STATEMENT('cdkpf-cross-reg')] } } },
    });
  }
  if (kind !== 'discoverer') {
    add({ CrossBus: { Type: BUS, Properties: { Name: 'cdkpf-cross-bus' } }, CrossDisc: { Type: `${NS}Discoverer`, Properties: { SourceArn: { 'Fn::GetAtt': ['CrossBus', 'Arn'] } } } });
  }
  return out;
}

// ---------------------------------------------------------------- known gaps

export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const eventschemas: ApiFamily = {
  name: 'eventschemas',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-eventschemas-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = Object.keys(pass?.Resources ?? {}).filter((x) => SCHEMA_KINDS.includes(KIND_OF[pass.Resources[x]?.Type])).sort();
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (!ft || ft.Type !== pass.Resources[id].Type) continue;
      const pp = propsAt(pass, id);
      const fp = propsAt(fail, id);
      for (const k of new Set([...Object.keys(pp), ...Object.keys(fp)])) {
        if (JSON.stringify(pp[k]) === JSON.stringify(fp[k])) continue;
        yield ['from-fail', withProps(pass, id, fp[k] === undefined ? deleteAt(pp, [k]) : setAt(pp, [k], fp[k]))];
      }
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const at of nodes(base)) yield ['omission', withProps(pass, id, deleteAt(base, at))];
      if (kind === 'registry') {
        for (const n of NAMES) yield ['registry-name', renameRegistry(pass, id, n)];
        for (const [k, p] of gDescription(base)) yield [k, withProps(pass, id, p)];
        for (const [k, p] of gTags(base)) yield [k, withProps(pass, id, p)];
      } else {
        const g = kind === 'schema' ? gSchema : kind === 'policy' ? gPolicy : gDiscoverer;
        for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      }
      yield* gSecond(pass, id);
      yield* crossMutants(pass, kind);
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    const rs: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
    const ids = Object.keys(rs).sort();
    for (const id of ids) {
      if (ids.length > 1) { const n = clone(template); delete n.Resources[id]; yield [`remove ${id}`, n]; }
      const props = propsAt(template, id);
      for (const at of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
