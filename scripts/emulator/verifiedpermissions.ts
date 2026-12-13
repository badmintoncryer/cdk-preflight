/**
 * emulator-sweep の Amazon Verified Permissions ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Verified Permissions リソースを API で作る:
 *   AWS::VerifiedPermissions::PolicyStore      -> CreatePolicyStore（+ Schema を PutSchema）、GetPolicyStore / GetSchema で往復
 *   AWS::VerifiedPermissions::PolicyTemplate   -> CreatePolicyTemplate、GetPolicyTemplate
 *   AWS::VerifiedPermissions::Policy           -> CreatePolicy、GetPolicy
 *   AWS::VerifiedPermissions::IdentitySource   -> CreateIdentitySource、GetIdentitySource
 *   AWS::VerifiedPermissions::PolicyStoreAlias -> CreatePolicyStoreAlias、GetPolicyStoreAlias
 * 参照の順（Ref / GetAtt / Fn::Sub / DependsOn）に作り、片付けは逆順（別名を消してから、削除保護を外してポリシーストアを消す。
 * ストアを消せば中のポリシー・テンプレート・ID ソースも消える）。
 *
 * Ref の値は CloudFormation と同じく primaryIdentifier を `|` でつないだもの（Policy は `<PolicyId>|<PolicyStoreId>`、
 * PolicyTemplate は `<PolicyStoreId>|<PolicyTemplateId>`、IdentitySource は `<IdentitySourceId>|<PolicyStoreId>`、
 * レジストリスキーマの primaryIdentifier の順、pf-avp-template-linked-id-not-ref の記録と同じ）。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-verifiedpermissions の Create*Input$）をたどって写す。CloudFormation の名前の
 * 先頭を小文字にしたものが API の名前で、違うのは PolicyStore の Schema（CreatePolicyStore に無く PutSchema の
 * definition で別に送る）、Tags（Key/Value のリストが API ではマップ）、DeletionProtection（{ Mode } が API では文字列）だけ。それ以外の知らない項目は MapperError。
 *
 * エミュレータの ValidationException は message が "Invalid input" だけで、中身は fieldList（path と message）にある。
 * CloudFormation のイベントは `Invalid input (...). At <path>: <message>` と出すので、同じ形に組み立てて errorMessage にする。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as avpSdk from '@aws-sdk/client-verifiedpermissions';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateIdentitySourceCommand, CreatePolicyCommand, CreatePolicyStoreAliasCommand, CreatePolicyStoreCommand, CreatePolicyTemplateCommand,
  DeletePolicyStoreAliasCommand, DeletePolicyStoreCommand, GetIdentitySourceCommand, GetPolicyCommand, GetPolicyStoreAliasCommand,
  GetPolicyStoreCommand, GetPolicyTemplateCommand, GetSchemaCommand, ListPolicyStoresCommand, ListTagsForResourceCommand, PutSchemaCommand,
  UpdatePolicyStoreCommand, VerifiedPermissionsClient,
} from '@aws-sdk/client-verifiedpermissions';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::VerifiedPermissions::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

export type Kind = 'store' | 'template' | 'policy' | 'identity' | 'alias';
/** 同じ深さのときに作る順。 */
const KINDS: readonly Kind[] = ['store', 'template', 'policy', 'identity', 'alias'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}PolicyStore`]: 'store',
  [`${NS}PolicyTemplate`]: 'template',
  [`${NS}Policy`]: 'policy',
  [`${NS}IdentitySource`]: 'identity',
  [`${NS}PolicyStoreAlias`]: 'alias',
};

/** 作ったリソースの ID（call で実際の値に替える）。 */
export const idToken = (id: string) => `\${cdkpf:id:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
/** ポリシー・テンプレート・ID ソースが属するストアの ID（Ref の複合値に使う）。 */
export const storeOfToken = (id: string) => `\${cdkpf:store:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(id|arn|store):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** Ref / GetAtt の値。 */
function refValue(resources: Record<string, any>, id: string, attr?: string): string | undefined {
  const t = typeof id === 'string' ? resources[id]?.Type : undefined;
  const kind = t === undefined ? undefined : KIND_OF[t];
  if (kind === undefined) return undefined;
  switch (kind) {
    case 'store':
      if (attr === undefined || attr === 'PolicyStoreId') return idToken(id);
      return attr === 'Arn' ? arnToken(id) : undefined;
    case 'policy':
      if (attr === undefined) return `${idToken(id)}|${storeOfToken(id)}`;
      return attr === 'PolicyId' ? idToken(id) : undefined;
    case 'template':
      if (attr === undefined) return `${storeOfToken(id)}|${idToken(id)}`;
      return attr === 'PolicyTemplateId' ? idToken(id) : undefined;
    case 'identity':
      if (attr === undefined) return `${idToken(id)}|${storeOfToken(id)}`;
      return attr === 'IdentitySourceId' ? idToken(id) : undefined;
    case 'alias':
      return attr === undefined ? idToken(id) : undefined;
  }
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

/**
 * SDK のスキーマ参照をたどる: 遅延の関数、メンバーの [型, トレイト] の組、名前つきの単純型（[0, ns, name, traits, 型]、
 * PolicyStatement などの sensitive な文字列）をはがす。
 */
const deref = (s: any): any => {
  let x = s;
  for (;;) {
    if (typeof x === 'function') x = x();
    else if (Array.isArray(x) && x.length === 2 && (typeof x[0] === 'number' || typeof x[0] === 'function')) x = x[0];
    else if (Array.isArray(x) && x.length === 5 && x[0] === 0) x = x[4];
    else return x;
  }
};

const lowerFirst = (k: string) => k.charAt(0).toLowerCase() + k.slice(1);

/** CloudFormation の Tags（Key/Value のリスト）を API のマップに。 */
export function tagMap(v: unknown, where: string): Record<string, string> {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  const out: Record<string, string> = {};
  v.forEach((t, i) => {
    if (!isObj(t) || Object.keys(t).some((k) => k !== 'Key' && k !== 'Value')) throw new MapperError(`${where}[${i}]: not a Key/Value tag`);
    if (typeof t.Key !== 'string' || typeof t.Value !== 'string') throw new MapperError(`${where}[${i}]: Key and Value must be strings`);
    out[t.Key] = t.Value;
  });
  return out;
}

function stringMap(v: unknown, where: string): Record<string, string> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  const out: Record<string, string> = {};
  for (const [k, x] of Object.entries(v)) {
    if (typeof x !== 'string') throw new MapperError(`${where}.${k}: not a string: ${JSON.stringify(x)}`);
    out[k] = x;
  }
  return out;
}

/** CloudFormation の値を SDK スキーマの型に写す（名前は先頭を小文字に）。知らない項目は MapperError。 */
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
      const api = lowerFirst(k);
      const i = k === lowerFirst(k) || api === 'clientToken' ? -1 : names.indexOf(api);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[api] = toShape(x, types[i], `${where}.${k}`);
    }
    if (s[0] === 4 && Object.keys(out).length !== 1) throw new MapperError(`${where}: a union needs exactly one member, got ${Object.keys(out).join(', ') || 'none'}`);
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) return stringMap(v, where);
  // Smithy の Unit（EncryptionSettings の default）。中身の無いオブジェクトだけ
  if (s === 'unit') {
    if (!isObj(v) || Object.keys(v).length) throw new MapperError(`${where}: must be an empty object`);
    return {};
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA: Readonly<Record<Kind, any>> = {
  store: (avpSdk as any)['CreatePolicyStoreInput$'],
  template: (avpSdk as any)['CreatePolicyTemplateInput$'],
  policy: (avpSdk as any)['CreatePolicyInput$'],
  identity: (avpSdk as any)['CreateIdentitySourceInput$'],
  alias: (avpSdk as any)['CreatePolicyStoreAliasInput$'],
};

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly input: Record<string, unknown>;
  /** PolicyStore の Schema.CedarJson（PutSchema）。 */
  readonly schema?: string;
  /** 先に作るもの（参照と DependsOn）。 */
  readonly deps: string[];
}

export interface AvpApiInput {
  /** 作る順。 */
  readonly calls: ResourceCall[];
}

function tokenRefs(v: unknown): string[] {
  const out = new Set<string>();
  for (const m of JSON.stringify(v).matchAll(TOKEN_RE)) out.add(m[2]);
  return [...out];
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p0 = props === undefined ? {} : props;
  if (!isObj(p0)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const p = resolveValue(p0, resources, where) as Record<string, any>;
  let schema: string | undefined;
  let tags: Record<string, string> | undefined;
  let deletionProtection: string | undefined;
  if (kind === 'store') {
    if ('Schema' in p) {
      const sd = p.Schema;
      if (!isObj(sd) || Object.keys(sd).some((k) => k !== 'CedarJson')) throw new MapperError(`unhandled fields in ${where}.Schema: ${isObj(sd) ? Object.keys(sd).join(', ') : typeof sd}`);
      // CedarJson が無い Schema は CloudFormation のスキーマ上は通る。API の PutSchema は definition の union が空で送れない
      if (!('CedarJson' in sd)) throw new MapperError(`${where}.Schema: no CedarJson`);
      if (typeof sd.CedarJson !== 'string') throw new MapperError(`${where}.Schema.CedarJson: not a string`);
      schema = sd.CedarJson;
      delete p.Schema;
    }
    if ('Tags' in p) {
      tags = tagMap(p.Tags, `${where}.Tags`);
      delete p.Tags;
    }
    if ('DeletionProtection' in p) {
      const dp = p.DeletionProtection;
      if (!isObj(dp) || Object.keys(dp).some((k) => k !== 'Mode') || typeof dp.Mode !== 'string') {
        throw new MapperError(`${where}.DeletionProtection: only { Mode: <string> } is mapped`);
      }
      deletionProtection = dp.Mode;
      delete p.DeletionProtection;
    }
  }
  const input = toShape(p, SCHEMA[kind], where) as Record<string, unknown>;
  if (tags) input.tags = tags;
  // CloudFormation の DeletionProtection { Mode } は API では文字列そのもの
  if (deletionProtection !== undefined) input.deletionProtection = deletionProtection;
  return { logicalId, kind, input, ...(schema !== undefined ? { schema } : {}), deps: tokenRefs(input) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

export function toApiInput(template: any): AvpApiInput {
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
    const c = mapResource(String(r.Type), r.Properties, id, resources);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...c.deps, ...dependsOn.filter((d: unknown) => typeof d === 'string' && KIND_OF[resources[d]?.Type] !== undefined)])];
    calls.push({ ...c, deps });
  }
  if (!calls.length) throw new MapperError('no AWS::VerifiedPermissions resource');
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

export interface TokenValues { id: Record<string, string>; arn: Record<string, string>; store: Record<string, string> }

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, values: TokenValues): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m, k: 'id' | 'arn' | 'store', id: string) => {
    const x = values[k][id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, VerifiedPermissionsClient>();
function client(conn: EmulatorConnection): VerifiedPermissionsClient {
  let c = clientCache.get(conn);
  if (!c) {
    c = new VerifiedPermissionsClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clientCache.set(conn, c);
  }
  return c;
}

/** ValidationException の fieldList を CloudFormation のイベントと同じ `At <path>: <message>` の形で message に足す。 */
export function errorText(e: any, message: string): string {
  const fl: any[] = Array.isArray(e?.fieldList) ? e.fieldList : [];
  const parts = fl.map((f) => `At ${String(f?.path ?? '')}: ${String(f?.message ?? '')}`);
  return parts.length ? `${message}. ${parts.join('. ')}` : message;
}

/** 往復比較用: 送ったが Get に出ない項目（clientToken、tags、encryptionSettings、policyStoreId）を外す。 */
export function roundTripView(kind: Kind, input: Record<string, unknown>): Record<string, unknown> {
  const v = clone(input);
  delete v.clientToken;
  delete v.tags;
  if (kind === 'store') delete v.encryptionSettings;
  if (kind === 'alias') delete v.aliasName;
  return v;
}

interface Created { readonly kind: Kind; readonly logicalId: string; readonly input: Record<string, any>; readonly id: string; readonly storeId: string; readonly schema?: string }

async function getOf(c: VerifiedPermissionsClient, x: Created): Promise<any> {
  switch (x.kind) {
    case 'store': return c.send(new GetPolicyStoreCommand({ policyStoreId: x.id }));
    case 'template': return c.send(new GetPolicyTemplateCommand({ policyStoreId: x.storeId, policyTemplateId: x.id }));
    case 'policy': return c.send(new GetPolicyCommand({ policyStoreId: x.storeId, policyId: x.id }));
    case 'identity': return c.send(new GetIdentitySourceCommand({ policyStoreId: x.storeId, identitySourceId: x.id }));
    case 'alias': return c.send(new GetPolicyStoreAliasCommand({ aliasName: x.id }));
  }
  return undefined;
}

/** 削除保護を外してからストアを消す（中のポリシーなどはストアと一緒に消える）。 */
async function removeStore(c: VerifiedPermissionsClient, id: string): Promise<void> {
  try {
    const got = await c.send(new GetPolicyStoreCommand({ policyStoreId: id }));
    if (got.deletionProtection === 'ENABLED') {
      await c.send(new UpdatePolicyStoreCommand({ policyStoreId: id, validationSettings: got.validationSettings!, deletionProtection: 'DISABLED' }));
    }
  } catch {
    // Get / Update に失敗しても Delete は試す
  }
  await c.send(new DeletePolicyStoreCommand({ policyStoreId: id }));
}

/**
 * 呼び出しの前に、前の呼び出しの取りこぼし（ストア）を消す。エミュレータに上限があるかは分からないが、
 * 取りこぼしが溜まって偽の疑いを出さないように（AGENTS.md の round 5 の教訓）。
 */
async function wipe(c: VerifiedPermissionsClient): Promise<void> {
  const stores = (await c.send(new ListPolicyStoresCommand({ maxResults: 50 }))).policyStores ?? [];
  for (const s of stores) await removeStore(c, String(s.policyStoreId)).catch(() => undefined);
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: AvpApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = client(conn);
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
    return { outcome: 'rejected', errorCode: se.code, errorMessage: errorText(e, se.message) };
  };
  const values: TokenValues = { id: {}, arn: {}, store: {} };
  try {
    await wipe(c);
  } catch (e) {
    return fail('wipe', e);
  }
  try {
    const created: Created[] = [];
    for (const r of input.calls) {
      let send: Record<string, any>;
      try {
        send = replaceTokens(r.input, values);
      } catch (e) {
        return fail('tokens', e);
      }
      let id: string;
      let storeId = '';
      try {
        if (r.kind === 'store') {
          const res = await c.send(new CreatePolicyStoreCommand({ ...send, clientToken: randomBytes(16).toString('hex') } as any));
          id = String(res.policyStoreId);
          storeId = id;
          values.arn[r.logicalId] = String(res.arn);
          const sid = id;
          cleanup.push(() => removeStore(c, sid));
          if (r.schema !== undefined) await c.send(new PutSchemaCommand({ policyStoreId: id, definition: { cedarJson: r.schema } }));
        } else if (r.kind === 'alias') {
          const res = await c.send(new CreatePolicyStoreAliasCommand(send as any));
          id = String(res.aliasName);
          storeId = String(res.policyStoreId);
          const an = id;
          cleanup.push(() => c.send(new DeletePolicyStoreAliasCommand({ aliasName: an })));
        } else {
          storeId = String(send.policyStoreId);
          const req = { ...send, clientToken: randomBytes(16).toString('hex') } as any;
          if (r.kind === 'template') id = String((await c.send(new CreatePolicyTemplateCommand(req))).policyTemplateId);
          else if (r.kind === 'policy') id = String((await c.send(new CreatePolicyCommand(req))).policyId);
          else id = String((await c.send(new CreateIdentitySourceCommand(req))).identitySourceId);
        }
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      values.id[r.logicalId] = id;
      values.store[r.logicalId] = storeId;
      created.push({ kind: r.kind, logicalId: r.logicalId, input: send, id, storeId, ...(r.schema !== undefined ? { schema: r.schema } : {}) });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      let got: any;
      try {
        got = await getOf(c, x);
      } catch (e) {
        return fail(`get ${x.logicalId}`, e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.kind, x.input)), canonicalJson(got ?? {}), `${x.logicalId}.`));
      if (x.kind === 'store' && x.schema !== undefined) {
        try {
          const s = await c.send(new GetSchemaCommand({ policyStoreId: x.id }));
          let same: boolean;
          try {
            same = JSON.stringify(canonicalJson(JSON.parse(String(s.schema)))) === JSON.stringify(canonicalJson(JSON.parse(x.schema)));
          } catch {
            same = String(s.schema) === x.schema;
          }
          if (!same) mismatches.push(`${x.logicalId}.Schema: submitted ${x.schema.slice(0, 60)} != returned ${String(s.schema).slice(0, 60)}`);
        } catch (e) {
          return fail(`get schema ${x.logicalId}`, e);
        }
      }
      if (x.kind === 'store' && isObj(x.input.tags)) {
        try {
          const t = await c.send(new ListTagsForResourceCommand({ resourceArn: values.arn[x.logicalId] }));
          mismatches.push(...subsetMismatches(canonicalJson(x.input.tags), canonicalJson(t.tags ?? {}), `${x.logicalId}.Tags.`));
        } catch (e) {
          return fail(`get tags ${x.logicalId}`, e);
        }
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするリソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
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
  if (depth > 10 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 10) return [];
  const here: [Path, unknown][] = at.length ? [[at, v]] : [];
  if (intrinsic(v)) return here;
  if (Array.isArray(v)) return [...here, ...v.flatMap((x, i) => nodes(x, [...at, i], depth + 1))];
  if (isObj(v)) return [...here, ...Object.entries(v).flatMap(([k, x]) => nodes(x, [...at, k], depth + 1))];
  return here;
}

const getAt = (v: any, at: Path): any => at.reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), v);

function setAt<T>(base: T, at: Path, value: unknown): T {
  const w: any = clone(base);
  let o: any = w;
  for (let i = 0; i < at.length - 1; i++) {
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
    o = o[at[i]];
  }
  o[at[at.length - 1]] = clone(value);
  return w;
}

function deleteAt<T>(base: T, at: Path): T {
  const w: any = clone(base);
  const parent = getAt(w, at.slice(0, -1));
  const k = at[at.length - 1];
  if (Array.isArray(parent) && typeof k === 'number') parent.splice(k, 1);
  else if (isObj(parent)) delete parent[k as string];
  return w;
}

/** CloudFormation プロパティの葉の値の代表（キー名ごと）。 */
const ENUMS: Record<string, unknown[]> = {
  Mode: ['OFF', 'STRICT', 'ENABLED', 'DISABLED', 'off', ''],
};
const STRINGS: Record<string, string[]> = {
  AliasName: ['policy-store-alias/a', 'policy-store-alias/', 'policy-store-alias/a/b', 'policy-store-alias/a_b-c', 'policy-store-alias/a b',
    `policy-store-alias/${'a'.repeat(131)}`, `policy-store-alias/${'a'.repeat(132)}`, 'a', 'Policy-Store-Alias/a', ''],
  Description: ['', 'a'.repeat(150), 'a'.repeat(151)],
  Name: ['', 'name', 'a/b_c-d', 'a b', 'a'.repeat(150), 'a'.repeat(151)],
  EntityType: ['MyApp::User', 'User', 'MyApp::Ghost', 'My-App::User', '::User', ''],
  EntityId: ['u1', '', 'a b', 'a"b', 'a'.repeat(200), 'a'.repeat(201)],
  PrincipalEntityType: ['MyApp::User', 'User', 'MyApp::Ghost', 'My-App::User', ''],
  Issuer: ['https://accounts.google.com', 'https://accounts.google.com/', 'http://accounts.google.com', 'https://accounts.google.com?a=b',
    'https://accounts.google.com#f', 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_abc', ''],
  EntityIdPrefix: ['', 'p', 'a'.repeat(100), 'a'.repeat(101)],
  PrincipalIdClaim: ['sub', '', 'email'],
  GroupClaim: ['groups', ''],
  GroupEntityType: ['MyApp::Group', 'Group', ''],
};

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined || key === 'Statement' || key === 'CedarJson') continue;
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const strs = STRINGS[key];
    if (strs) for (const e of strs) if (e !== v) yield ['format', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && !strs) yield ['empty-string', setAt(base, at, '')];
  }
}

/** 項目を足す（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Record<Kind, [Path, unknown[]][]>> = {
  store: [
    [['Description'], ['d']],
    [['DeletionProtection'], [{ Mode: 'ENABLED' }, { Mode: 'DISABLED' }]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }]]],
    [['Schema'], [{ CedarJson: '{"MyApp":{"entityTypes":{"User":{}},"actions":{"view":{}}}}' }, { CedarJson: '{}' }]],
  ],
  template: [[['Description'], ['d']], [['Name'], ['n']]],
  policy: [[['Name'], ['n']]],
  identity: [[['PrincipalEntityType'], ['MyApp::User']]],
  alias: [],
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

/** fail テンプレートとの差を 1 か所ずつ pass に持ち込む。 */
function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(fail)) {
    const v = getAt(fail, at);
    if (getAt(base, at) === undefined && (intrinsic(v) || Array.isArray(v) || isObj(v))) yield ['fail-diff', setAt(base, at, v)];
  }
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

/**
 * Cedar の文（Static.Statement / PolicyTemplate.Statement）を 1 か所ずつ変える。文法（効果・スコープの順と数・演算子・
 * 条件・スロット・コメント・注釈・予約語・単項演算子の深さ・like）の両側。
 */
export function statementVariants(s: string): string[] {
  const out: string[] = [];
  const rep = (a: string | RegExp, b: string) => { const x = s.replace(a, b); if (x !== s) out.push(x); };
  const trimmed = s.trim();
  const body = trimmed.replace(/;\s*$/, '');
  rep(/;\s*$/, '');
  out.push(`${trimmed};`);
  out.push(`${trimmed}\n${trimmed}`);
  rep(/^\s*permit/, 'forbid');
  rep(/^\s*forbid/, 'permit');
  rep(/^\s*(permit|forbid)/, 'allow');
  rep(/^\s*(permit|forbid)/, 'Permit');
  out.push(`// comment\n${trimmed}`);
  out.push(`/* comment */ ${trimmed}`);
  out.push(`@id("a") ${trimmed}`);
  out.push(`@id("a") @id("b") ${trimmed}`);
  out.push(`${body} when { true };`);
  out.push(`${body} unless { false };`);
  out.push(`${body} when {};`);
  out.push(`${body} if { true };`);
  out.push(`${body} when { true } unless { false };`);
  out.push(`${body} when { !!!!!true };`);
  out.push(`${body} when { !!!!true };`);
  out.push(`${body} when { --1 == 1 };`);
  out.push(`${body} when { "a" like "a*" };`);
  out.push(`${body} when { "a" like 3 };`);
  out.push(`${body} when { principal = principal };`);
  out.push(`${body} when { principal == ?principal };`);
  out.push(`${body} when { context.if == 1 };`);
  out.push(`${body} when { if == 1 };`);
  out.push(`${body} when { principal.name == "a" };`);
  out.push(`${body} when { (true };`);
  rep(/\bprincipal\s*,/, 'principal, principal,');
  rep(/\bresource\s*\)/, 'resource, context)');
  rep(/\(\s*principal([^,]*),\s*action([^,]*),\s*resource([^)]*)\)/, '(action$2, principal$1, resource$3)');
  rep(/\(\s*principal([^,]*),\s*action([^,]*),\s*resource([^)]*)\)/, '(principal$1, action$2)');
  rep(/\(\s*principal([^,]*),\s*action([^,]*),\s*resource([^)]*)\)/, '(principal, action, resource)');
  rep(/\bprincipal\s*,/, 'principal == ?principal,');
  rep(/\bresource\s*\)/, 'resource == ?resource)');
  rep(/\bprincipal\s*,/, 'principal in ?principal,');
  rep(/\bprincipal\s*,/, 'principal is MyApp::User,');
  rep(/\bprincipal\s*,/, 'principal is MyApp::User in ?principal,');
  rep(/\bprincipal\s*,/, 'principal == MyApp::User::"alice",');
  rep(/\bprincipal\s*,/, 'principal == MyApp::User::alice,');
  rep(/\bprincipal\s*,/, 'principal == ?resource,');
  rep(/\baction\s*,/, 'action == ?action,');
  rep(/\baction\s*,/, 'action is Action,');
  rep(/\baction\s*,/, 'action == Action::"view",');
  rep(/\baction\s*,/, 'action in [Action::"view", Action::"edit"],');
  rep(/\baction\s*,/, 'action in [],');
  rep(/\baction\s*,/, 'action == MyApp::Action::"view",');
  rep(/\bresource\s*\)/, 'resource == MyApp::Photo::"p1")');
  rep(/\bresource\s*\)/, 'resource is MyApp::Photo)');
  rep(/\bresource\s*\)/, 'resource in ?resource)');
  rep(/\bresource\s*\)/, 'resource == ?principal)');
  rep(/==\s*\?principal/, '');
  rep(/==\s*\?resource/, '');
  rep(/\?principal/, '?resource');
  rep(/\?resource/, '?principal');
  rep(/==/, '=');
  rep(/==/, '===');
  rep(/==/, '!=');
  rep(/\bin\b/, '==');
  rep(/"([^"]*)"/, '$1');
  rep(/"([^"]*)"/, "'$1'");
  rep(/::"/, '::""');
  rep(/MyApp::/, 'Ghost::');
  rep(/MyApp::User/, 'MyApp::Widget');
  rep(/\(/, '((');
  rep(/\)\s*;?\s*$/, '');
  rep(/\{/, '{{');
  out.push('');
  out.push(' ');
  out.push(`${trimmed} // trailing`);
  out.push(`${trimmed} /* unterminated`);
  return [...new Set(out)].filter((x) => x !== s);
}

function* gStatements(base: P): Gen {
  const paths: Path[] = [['Statement'], ['Definition', 'Static', 'Statement']];
  for (const at of paths) {
    const v = getAt(base, at);
    if (typeof v !== 'string') continue;
    for (const s of statementVariants(v)) yield ['statement', setAt(base, at, s)];
  }
}

/** Cedar JSON スキーマの値の代表（キー名ごと）。 */
const SCHEMA_TYPES = ['String', 'Long', 'Boolean', 'Set', 'Record', 'Entity', 'Extension', 'Integer', 'string', 'Ghost', ''];
const SCHEMA_VALUES: Record<string, unknown[]> = {
  type: SCHEMA_TYPES,
  name: ['ipaddr', 'decimal', 'datetime', 'duration', 'nosuchext', 'MyApp::User', 'User', 'Ghost', ''],
  required: [true, false, 'true'],
};

/** Cedar JSON スキーマ（Schema.CedarJson）を 1 か所ずつ変える。JSON でなければ構文の両側だけ。 */
export function schemaVariants(json: string): string[] {
  const out: string[] = [];
  let doc: unknown;
  try {
    doc = JSON.parse(json);
  } catch {
    return ['{}', '[]', ''];
  }
  out.push('', '{}', '[]', 'null', '"x"', `${json}x`, json.slice(0, -1));
  if (!isObj(doc)) return out;
  const enc = (d: unknown) => JSON.stringify(d);
  for (const [at] of nodes(doc)) out.push(enc(deleteAt(doc, at)));
  for (const [at, v] of nodes(doc)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (isObj(v)) {
      out.push(enc(setAt(doc, [...at, 'bogusKey'], 1)));
      if (Object.keys(v).length) out.push(enc(setAt(doc, at, {})));
    }
    if (Array.isArray(v)) {
      if (v.length) out.push(enc(setAt(doc, at, [...v, v[0]])), enc(setAt(doc, at, [])));
      out.push(enc(setAt(doc, at, [...v, 'Ghost'])));
    }
    if (key !== undefined && SCHEMA_VALUES[key]) for (const x of SCHEMA_VALUES[key]) if (x !== v) out.push(enc(setAt(doc, at, x)));
    if (key === 'type' && v === 'Set') out.push(enc(setAt(doc, [...at.slice(0, -1), 'element'], { type: 'String' })));
    if (key === 'type' && v === 'Entity') out.push(enc(setAt(doc, [...at.slice(0, -1), 'name'], 'Ghost')));
  }
  // 名前空間・エンティティ型・アクション名（キー）の書式
  const NAMES = ['', 'My-App', '__cedar', 'if', 'a'.repeat(100), 'a'.repeat(101), 'Action', 'My App', 'a::b'];
  for (const ns of Object.keys(doc)) {
    for (const n of NAMES) if (n !== ns) out.push(enc({ ...Object.fromEntries(Object.entries(doc).filter(([k]) => k !== ns)), [n]: doc[ns] }));
    const body = doc[ns];
    if (!isObj(body)) continue;
    for (const sect of ['entityTypes', 'actions', 'commonTypes']) {
      const m = body[sect];
      if (!isObj(m)) {
        if (sect !== 'commonTypes') continue;
        out.push(enc(setAt(doc, [ns, 'commonTypes'], { T: { type: 'String' } })));
        continue;
      }
      for (const k of Object.keys(m).slice(0, 2)) {
        for (const n of ['if', 'My-Type', 'Action', '', 'a b']) {
          if (n === k) continue;
          const renamed = Object.fromEntries(Object.entries(m).map(([kk, vv]) => [kk === k ? n : kk, vv]));
          out.push(enc(setAt(doc, [ns, sect], renamed)));
        }
      }
    }
    if (isObj(body.entityTypes)) {
      const first = Object.keys(body.entityTypes)[0];
      if (first !== undefined) {
        out.push(enc(setAt(doc, [ns, 'entityTypes', first, 'memberOfTypes'], ['Ghost'])));
        out.push(enc(setAt(doc, [ns, 'entityTypes', first, 'shape'], { type: 'String' })));
        out.push(enc(setAt(doc, [ns, 'entityTypes', first, 'shape'], { type: 'Record', attributes: { a: { type: 'Set' } } })));
        out.push(enc(setAt(doc, [ns, 'entityTypes', first, 'shape'], { type: 'Record', attributes: { a: { type: 'Entity', name: 'Ghost' } } })));
        out.push(enc(setAt(doc, [ns, 'entityTypes', first, 'shape'], { type: 'Record', attributes: { a: { type: 'Extension', name: 'nosuchext' } } })));
      }
    }
    if (isObj(body.actions)) {
      const first = Object.keys(body.actions)[0];
      if (first !== undefined) {
        out.push(enc(setAt(doc, [ns, 'actions', first, 'appliesTo'], { principalTypes: ['Ghost'], resourceTypes: [] })));
        out.push(enc(setAt(doc, [ns, 'actions', first, 'appliesTo'], { principalTypes: [], resourceTypes: ['Ghost'] })));
        out.push(enc(setAt(doc, [ns, 'actions', first, 'memberOf'], [{ id: 'ghost' }])));
      }
    }
  }
  return [...new Set(out)].filter((x) => x !== json);
}

function* gSchema(base: P): Gen {
  const v = getAt(base, ['Schema', 'CedarJson']);
  if (typeof v !== 'string') return;
  for (const s of schemaVariants(v)) yield ['schema', setAt(base, ['Schema', 'CedarJson'], s)];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const verifiedpermissions: ApiFamily = {
  name: 'verifiedpermissions',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-avp-')).sort(),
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
      const base = clone(propsAt(pass, id));
      for (const g of [gStatements, gSchema]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gValues, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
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
