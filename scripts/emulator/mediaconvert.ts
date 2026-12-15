/**
 * emulator-sweep の AWS Elemental MediaConvert ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの MediaConvert リソースを API で作る:
 *   AWS::MediaConvert::Queue       -> CreateQueue、GetQueue（+ ListTagsForResource）で往復
 *   AWS::MediaConvert::Preset      -> CreatePreset（SettingsJson -> Settings）、GetPreset で往復
 *   AWS::MediaConvert::JobTemplate -> CreateJobTemplate（SettingsJson -> Settings）、GetJobTemplate で往復
 * キュー -> プリセット -> ジョブテンプレートの順に作り（ジョブテンプレートの Queue / HopDestinations、出力の Preset は
 * エミュレータが引く: 存在しないキューは NotFoundException、2026-12-14 に 1.0.1111 で実測）、片付けは逆順。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-mediaconvert の Create*Request$）をたどって写す。CloudFormation と API の
 * 名前は同じで、違うのは SettingsJson -> Settings だけ（CloudFormation の SettingsJson は API の settings オブジェクトを
 * PascalCase で書いたもの。SDK がワイヤの camelCase に直す）。知らない項目は MapperError（SDK のシリアライザは
 * モデルに無い項目を黙って捨てるので、ここで止めないと送っていない入力を「受理された」ことになる）。
 * Queue の ReservationPlanSettings と JobTemplate の ElementalInferenceSettings は CloudFormation に無い。
 *
 * 組み込み関数: Ref（擬似パラメータ、テンプレートのキュー / プリセット / ジョブテンプレートは名前）、Fn::GetAtt（Arn / Name）、
 * Fn::Sub（同じ値）だけ解く。それ以外は MapperError。ARN の勘定科目はエミュレータの 000000000000（テンプレートの
 * 123456789012 はそのまま送る。エミュレータの CreateJobTemplate は HopDestinations のキュー ARN の勘定科目を見ない、同日実測）。
 *
 * 名前: 書かれたとおりに送る（MediaConvert の名前は勘定科目ごとに一意なので、呼び出しの前に同じ名前の取りこぼしを消す）。
 * 書かれていなければ CloudFormation と同じく生成する。
 */
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as mcSdk from '@aws-sdk/client-mediaconvert';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateJobTemplateCommand, CreatePresetCommand, CreateQueueCommand, DeleteJobTemplateCommand, DeletePresetCommand, DeleteQueueCommand,
  GetJobTemplateCommand, GetPresetCommand, GetQueueCommand, ListTagsForResourceCommand, MediaConvertClient,
} from '@aws-sdk/client-mediaconvert';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::MediaConvert::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

export type Kind = 'queue' | 'preset' | 'jobtemplate';
const ORDER: readonly Kind[] = ['queue', 'preset', 'jobtemplate'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Queue`]: 'queue',
  [`${NS}Preset`]: 'preset',
  [`${NS}JobTemplate`]: 'jobtemplate',
};
const ARN_PART: Readonly<Record<Kind, string>> = { queue: 'queues', preset: 'presets', jobtemplate: 'jobTemplates' };

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** CloudFormation が名前を生成するときの名前（決定的。呼び出しの前に同じ名前を消すので衝突しない）。 */
export function nameOf(id: string, props: Record<string, any>): string {
  return typeof props.Name === 'string' ? props.Name : `cdkpf-${id.toLowerCase().replace(/[^a-z0-9]/g, '')}-gen`;
}

function refValue(resources: Record<string, any>, id: string, attr?: string): string {
  if (attr === undefined && PSEUDO[id] !== undefined) return PSEUDO[id];
  const r = resources[id];
  const kind = KIND_OF[r?.Type];
  if (!kind) throw new MapperError(`reference to ${id} (${r?.Type ?? 'not in template'}) is not supported`);
  const name = nameOf(id, isObj(r.Properties) ? r.Properties : {});
  if (attr === undefined || attr === 'Name') return name;
  if (attr === 'Arn') return `arn:aws:mediaconvert:${REGION}:${EMULATOR_ACCOUNT}:${ARN_PART[kind]}/${name}`;
  throw new MapperError(`Fn::GetAtt ${id}.${attr} is not supported`);
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') return refValue(resources, String(v.Ref));
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const a = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(a) ? a : String(a).split('.');
    return refValue(resources, String(id), String(attr));
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    const s = v['Fn::Sub'];
    if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return s.replace(/\$\{([^}!]+)\}/g, (_m, name: string) => {
      const [id, attr] = name.split('.');
      return refValue(resources, id, attr);
    });
  }
  if (keys.some((k) => k === 'Ref' || k.startsWith('Fn::'))) throw new MapperError(`${where}: unsupported intrinsic ${keys.join(',')}`);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) out[k] = resolveValue(x, resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

const deref = (s: any): any => {
  let x = s;
  for (;;) {
    if (typeof x === 'function') x = x();
    else if (Array.isArray(x) && x.length === 2 && (typeof x[0] === 'function' || typeof x[0] === 'number')) x = x[0];
    else return x;
  }
};

function stringMap(v: unknown, where: string): Record<string, string> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  const out: Record<string, string> = {};
  for (const [k, x] of Object.entries(v)) {
    if (typeof x !== 'string') throw new MapperError(`${where}.${k}: not a string: ${JSON.stringify(x)}`);
    out[k] = x;
  }
  return out;
}

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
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
  if (Array.isArray(s) && s[0] === 2) {
    // AudioSelectors / CaptionSelectors などの名前つきマップ（値は構造体）
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) out[k] = toShape(x, s[5], `${where}.${k}`);
    return out;
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const sdk = mcSdk as any;
const S: Readonly<Record<Kind, any>> = {
  queue: sdk['CreateQueueRequest$'],
  preset: sdk['CreatePresetRequest$'],
  jobtemplate: sdk['CreateJobTemplateRequest$'],
};
/** CloudFormation が書けるプロパティ（registry schema、Arn は読み取り専用）。 */
const CFN_FIELDS: Readonly<Record<Kind, readonly string[]>> = {
  queue: ['Name', 'ConcurrentJobs', 'Description', 'MaximumConcurrentFeeds', 'PricingPlan', 'Status', 'Tags'],
  preset: ['Name', 'Category', 'Description', 'SettingsJson', 'Tags'],
  jobtemplate: ['Name', 'AccelerationSettings', 'Category', 'Description', 'HopDestinations', 'Priority', 'Queue', 'SettingsJson', 'StatusUpdateInterval', 'Tags'],
};

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** Create*Request（Name は書かれた名前か生成した名前）。 */
  readonly input: Record<string, unknown>;
}

export interface McApiInput {
  /** 作る順（キュー -> プリセット -> ジョブテンプレート、同じ種類は論理 ID 順）。 */
  readonly calls: ResourceCall[];
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (!kind) throw new MapperError(`unsupported resource type ${type}`);
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const unknown = Object.keys(p).filter((k) => !CFN_FIELDS[kind].includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${logicalId}: ${unknown.sort().join(', ')}`);
  const resolved = resolveValue(p, resources, logicalId) as Record<string, any>;
  const { SettingsJson, ...rest } = resolved;
  const raw: Record<string, unknown> = { ...rest, Name: nameOf(logicalId, p) };
  if (SettingsJson !== undefined) raw.Settings = SettingsJson;
  return { logicalId, kind, input: toShape(raw, S[kind], logicalId) as Record<string, unknown> };
}

export function toApiInput(template: any): McApiInput {
  const resources: Record<string, any> = template?.Resources ?? {};
  const calls: ResourceCall[] = [];
  for (const kind of ORDER) {
    for (const id of Object.keys(resources).sort()) {
      const r = resources[id];
      if (KIND_OF[r?.Type] !== kind) continue;
      if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
      calls.push(mapResource(r.Type, r.Properties, id, resources));
    }
  }
  const other = Object.keys(resources).filter((id) => KIND_OF[resources[id]?.Type] === undefined);
  if (other.length) throw new MapperError(`unsupported resources: ${other.map((id) => `${id} (${resources[id]?.Type})`).join(', ')}`);
  if (!calls.length) throw new MapperError('no MediaConvert resource in the template');
  return { calls };
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, MediaConvertClient>();
function client(conn: EmulatorConnection): MediaConvertClient {
  let c = clientCache.get(conn);
  if (!c) {
    c = new MediaConvertClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clientCache.set(conn, c);
  }
  return c;
}

const ignore = () => undefined;

async function remove(c: MediaConvertClient, kind: Kind, name: string): Promise<void> {
  if (kind === 'queue') await c.send(new DeleteQueueCommand({ Name: name })).catch(ignore);
  else if (kind === 'preset') await c.send(new DeletePresetCommand({ Name: name })).catch(ignore);
  else await c.send(new DeleteJobTemplateCommand({ Name: name })).catch(ignore);
}

async function create(c: MediaConvertClient, call: ResourceCall): Promise<{ arn?: string }> {
  const input = call.input as any;
  if (call.kind === 'queue') return { arn: (await c.send(new CreateQueueCommand(input))).Queue?.Arn };
  if (call.kind === 'preset') return { arn: (await c.send(new CreatePresetCommand(input))).Preset?.Arn };
  return { arn: (await c.send(new CreateJobTemplateCommand(input))).JobTemplate?.Arn };
}

async function readBack(c: MediaConvertClient, call: ResourceCall): Promise<Record<string, unknown>> {
  const name = String(call.input.Name);
  let got: any;
  if (call.kind === 'queue') got = (await c.send(new GetQueueCommand({ Name: name }))).Queue;
  else if (call.kind === 'preset') got = (await c.send(new GetPresetCommand({ Name: name }))).Preset;
  else got = (await c.send(new GetJobTemplateCommand({ Name: name }))).JobTemplate;
  const out: Record<string, unknown> = { ...got };
  if (call.input.Tags !== undefined && got?.Arn) {
    out.Tags = (await c.send(new ListTagsForResourceCommand({ Arn: got.Arn }))).ResourceTags?.Tags ?? {};
  }
  return out;
}

/** 往復比較用: 読み戻しに名前の違う項目（Queue は ARN で戻る）を外す。 */
export function roundTripView(call: ResourceCall): Record<string, unknown> {
  const v = clone(call.input);
  if (call.kind === 'jobtemplate') {
    // Queue と HopDestinations[].Queue は名前でも ARN でも書けて、読み戻しは ARN（エミュレータで実測）
    delete v.Queue;
    if (Array.isArray(v.HopDestinations)) for (const h of v.HopDestinations as any[]) delete h.Queue;
  }
  return v;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: McApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = client(conn);
  const created: ResourceCall[] = [];
  try {
    // 取りこぼし（同じ名前）を先に消す
    for (const k of [...api.calls].reverse()) await remove(c, k.kind, String(k.input.Name));
    for (const k of api.calls) {
      try {
        await create(c, k);
        created.push(k);
      } catch (e) {
        const se = serviceError(e);
        if (!se) return { outcome: 'inconclusive', stage: `create-${k.kind}`, errorMessage: String((e as Error)?.message ?? e) };
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${k.logicalId}: ${se.message}` };
      }
    }
    const mismatches: string[] = [];
    for (const k of api.calls) {
      let got: Record<string, unknown>;
      try {
        got = await readBack(c, k);
      } catch (e) {
        const se = serviceError(e);
        return { outcome: 'inconclusive', stage: `get-${k.kind}`, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e) };
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(k)), canonicalJson(got), `${k.logicalId}.`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const k of [...created].reverse()) await remove(c, k.kind, String(k.input.Name));
  }
}

// ---------------------------------------------------------------- template helpers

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
  if (depth > 14 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 14) return [];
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

/** SDK の列挙（H264RateControlMode など）: 値 -> その値を持つ列挙の名前と値の一覧。 */
const ENUMS: [string, string[]][] = Object.entries(sdk)
  .filter(([k, v]) => !k.endsWith('$') && isObj(v) && Object.keys(v).length > 0 && Object.values(v).every((x) => typeof x === 'string'))
  .map(([k, v]) => [k, Object.values(v as Record<string, string>)]);

/** 葉を持つ SDK の構造体の名前（H264Settings、AudioCodecSettings など）。CloudFormation の SettingsJson は Settings。 */
export function structAt(kind: Kind, at: Path): string | undefined {
  let sch: any = deref(S[kind]);
  let owner: string | undefined;
  for (const k of at.slice(0, -1)) {
    if (Array.isArray(sch) && (sch[0] === 3 || sch[0] === 4)) {
      const name = k === 'SettingsJson' && sch[2].startsWith('Create') ? 'Settings' : k;
      const i = (sch[4] as string[]).indexOf(String(name));
      if (i < 0) return undefined;
      sch = deref(sch[5][i]);
    } else if (Array.isArray(sch) && sch[0] === 1) sch = deref(sch[4]);
    else if (Array.isArray(sch) && sch[0] === 2) sch = deref(sch[5]);
    else return undefined;
  }
  if (Array.isArray(sch) && (sch[0] === 3 || sch[0] === 4)) owner = sch[2];
  return owner;
}

const commonPrefix = (a: string, b: string): number => {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  return i;
};

/**
 * 葉の列挙値の兄弟。その値を持つ列挙のうち、名前が項目名で終わり（RateControlMode）、持ち主の構造体名
 * （H264Settings、AudioCodecSettings）と頭の一致がいちばん長いものを選ぶ（H264RateControlMode、AudioCodec）。
 * 項目名で終わるものが無ければ、その値を持つ列挙が 1 つだけのときにそれ。決まらなければ空。
 */
export function enumSiblings(key: string, owner: string | undefined, value: string): string[] {
  const holders = ENUMS.filter(([, vs]) => vs.includes(value));
  const byKey = holders.filter(([n]) => n.endsWith(key));
  const score = (n: string) => (owner === undefined ? 0 : commonPrefix(n, owner));
  const ranked = [...byKey].sort((a, b) => score(b[0]) - score(a[0]) || a[0].length - b[0].length);
  const pick = ranked[0] ?? (holders.length === 1 ? holders[0] : undefined);
  return pick ? pick[1].filter((x) => x !== value) : [];
}

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, v * 10, 2147483647])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

const NAME_KEYS = new Set(['Name']);

function* gValues(kind: Kind, base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const strs = at.filter((k): k is string => typeof k === 'string');
    const key = strs[strs.length - 1];
    if (key === undefined || (at.length === 1 && NAME_KEYS.has(key))) continue;
    if (typeof v === 'number') for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string') {
      const sib = /^[A-Z0-9_]+$/.test(v) ? enumSiblings(key, structAt(kind, at), v) : [];
      for (const e of sib) yield ['enum', setAt(base, at, e)];
      if (sib.length) {
        yield ['enum', setAt(base, at, v.toLowerCase())];
        yield ['enum', setAt(base, at, 'PF_OTHER_VALUE')];
      } else if (v !== '') {
        yield ['empty-string', setAt(base, at, '')];
      }
    }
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

/** トップレベルに足す項目（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Record<Kind, [string, unknown[]][]>> = {
  queue: [
    ['Status', ['ACTIVE', 'PAUSED', 'ENABLED']],
    ['PricingPlan', ['ON_DEMAND', 'RESERVED']],
    ['ConcurrentJobs', [1, 0, 100, 101]],
    ['Description', ['d']],
    ['Tags', [{ k: 'v' }]],
  ],
  preset: [
    ['Category', ['c']],
    ['Description', ['d']],
    ['Tags', [{ k: 'v' }]],
  ],
  jobtemplate: [
    ['Priority', [-50, 0, 50, -51, 51]],
    ['StatusUpdateInterval', ['SECONDS_10', 'SECONDS_60', 'SECONDS_600', 'SECONDS_5']],
    ['AccelerationSettings', [{ Mode: 'DISABLED' }, { Mode: 'ENABLED' }, { Mode: 'PREFERRED' }, { Mode: 'FAST' }, {}]],
    ['HopDestinations', [
      [{ WaitMinutes: 10 }], [{ Queue: 'Default', WaitMinutes: 10 }], [{ Queue: 'Default', WaitMinutes: 10, Priority: 51 }], [{ Queue: 'Default' }], [],
    ]],
    ['Queue', ['Default', 'cdkpf-no-such-queue']],
    ['Category', ['c']],
    ['Description', ['d']],
    ['Tags', [{ k: 'v' }]],
  ],
};

function* gAdds(kind: Kind, base: P): Gen {
  for (const [k, vals] of ADDS[kind]) {
    if (base[k] !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, [k], v)];
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const mediaconvert: ApiFamily = {
  name: 'mediaconvert',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-mediaconvert-')).sort(),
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
      for (const g of [gOmission, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gValues(kind, base)) yield [k, withProps(pass, id, p)];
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
