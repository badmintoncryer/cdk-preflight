/**
 * emulator-sweep の Amazon DocumentDB Elastic Clusters ファミリー（AWS::DocDBElastic::Cluster）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのクラスターを DependsOn の順（同じ段は論理 ID 順）に
 * CreateCluster で作り、CREATING を抜けるまで GetCluster で待つ（CloudFormation のハンドラーも待つ。ACTIVE 以外で
 * 止まれば作成失敗なので拒否と数える）。受理されたら GetCluster と ListTagsForResource で往復を確かめ、
 * DeleteCluster して消えるまで待つ（クラスター名はアカウントで一意: 残すと後の変異体が ConflictException になる）。
 *
 * CloudFormation のレジストリスキーマ（aws-docdbelastic-cluster.json）と SDK のモデル（@aws-sdk/client-docdb-elastic
 * 3.1192.0 の CreateClusterInput$）を 2026-12-17 に突き合わせた。項目は同じで、名前の頭文字が大文字か小文字かだけが違う。
 * Tags だけ形が違う（CloudFormation は Key / Value の配列、API は文字列の写像。同じ Key が 2 度あれば MapperError）。
 * clientToken は API にしか無いので送らない。スキーマに無い項目、組み込み関数、Condition、ほかのリソースは MapperError
 * （このファミリーのテンプレートはクラスターだけで、サブネットやセキュリティグループを作る必要がない）。
 * 例外は AWS::SecretsManager::Secret の Ref（AuthType SECRET_ARN の AdminUserPassword）で、エミュレータのアカウントの
 * シークレット ARN の形に置き換え、シークレット自体は作らない（エミュレータ 1.0.1111 は SECRET_ARN の値を確かめない。
 * ARN でない文字列すら受理する、2026-12-17 に実測）。
 *
 * 名前: ClusterName は英字と数字を同じ種類の乱数の文字に替えて送る（rds.ts の rerandomize。長さとほかの文字は残すので、
 * 名前の書式と長さの検査は残る）。
 *
 * 往復: GetCluster の出力は入力と同じ camelCase の名前。パスワードと Tags 以外の送った項目を比べる。時間帯は
 * 大文字小文字を無視し（エミュレータは Thu:21:00-Thu:21:30 のように返す）、サブネットとセキュリティグループは順不同。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateClusterCommand, DeleteClusterCommand, DocDBElasticClient, GetClusterCommand, ListTagsForResourceCommand,
} from '@aws-sdk/client-docdb-elastic';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';
import { rerandomize } from './rds';

// ---------------------------------------------------------------- constants

export const CLUSTER = 'AWS::DocDBElastic::Cluster';
const SECRET = 'AWS::SecretsManager::Secret';
const SECRET_FIELDS = ['Description', 'GenerateSecretString', 'KmsKeyId', 'Name', 'SecretString', 'Tags'];
/** テンプレートのシークレットの Ref の代わり（エミュレータのアカウントの ARN の形）。 */
export const secretArn = (id: string) => `arn:aws:secretsmanager:us-east-1:000000000000:secret:cdkpf-${id.toLowerCase().replace(/[^a-z0-9]/g, '')}-AbCdEf`;

/** CloudFormation のレジストリスキーマにある書ける項目（ClusterArn / ClusterEndpoint は読み取り専用）。 */
export const CFN_FIELDS: readonly string[] = [
  'AdminUserName', 'AdminUserPassword', 'AuthType', 'BackupRetentionPeriod', 'ClusterName', 'KmsKeyId', 'PreferredBackupWindow',
  'PreferredMaintenanceWindow', 'ShardCapacity', 'ShardCount', 'ShardInstanceCount', 'SubnetIds', 'Tags', 'VpcSecurityGroupIds',
];
const STRINGS = new Set(['AdminUserName', 'AdminUserPassword', 'AuthType', 'ClusterName', 'KmsKeyId', 'PreferredBackupWindow', 'PreferredMaintenanceWindow']);
const INTEGERS = new Set(['BackupRetentionPeriod', 'ShardCapacity', 'ShardCount', 'ShardInstanceCount']);
const LISTS = new Set(['SubnetIds', 'VpcSecurityGroupIds']);

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));
const camel = (k: string) => k[0].toLowerCase() + k.slice(1);

// ---------------------------------------------------------------- mapper

function scalarString(v: unknown, where: string, secrets: ReadonlySet<string> = new Set()): string {
  if (isObj(v) && Object.keys(v).length === 1 && typeof v.Ref === 'string' && secrets.has(v.Ref)) return secretArn(v.Ref);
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

export interface ClusterCall {
  readonly logicalId: string;
  readonly input: Record<string, unknown>;
}

export function mapCluster(props: unknown, logicalId: string, secrets: ReadonlySet<string> = new Set()): ClusterCall {
  const where = `${logicalId}.Properties`;
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${where}: not an object`);
  const unknown = Object.keys(p).filter((k) => !CFN_FIELDS.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  const input: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    const at = `${where}.${k}`;
    if (STRINGS.has(k)) {input[camel(k)] = scalarString(v, at, k === 'AdminUserPassword' ? secrets : undefined);} else if (INTEGERS.has(k)) {input[camel(k)] = integer(v, at);} else if (LISTS.has(k)) {
      if (!Array.isArray(v)) throw new MapperError(`${at}: not a list`);
      input[camel(k)] = v.map((x, i) => scalarString(x, `${at}[${i}]`));
    } else {
      // Tags: [{Key, Value}] -> { Key: Value }
      if (!Array.isArray(v)) throw new MapperError(`${at}: not a list`);
      const tags: Record<string, string> = {};
      v.forEach((t, i) => {
        if (!isObj(t) || Object.keys(t).some((x) => x !== 'Key' && x !== 'Value')) throw new MapperError(`${at}[${i}]: not a {Key, Value} tag`);
        const key = scalarString(t.Key, `${at}[${i}].Key`);
        if (key in tags) throw new MapperError(`${at}[${i}]: duplicate tag key ${JSON.stringify(key)} cannot be expressed as a map`);
        tags[key] = scalarString(t.Value ?? '', `${at}[${i}].Value`);
      });
      input.tags = tags;
    }
  }
  return { logicalId, input };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

export function toApiInput(template: any): ClusterCall[] {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const deps = new Map<string, string[]>();
  const calls = new Map<string, ClusterCall>();
  const secrets = new Set<string>();
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    if (r.Type === SECRET) {
      const extra = Object.keys(isObj(r.Properties) ? r.Properties : {}).filter((k) => !SECRET_FIELDS.includes(k));
      if (extra.length) throw new MapperError(`unhandled fields in ${id}.Properties: ${extra.sort().join(', ')}`);
      secrets.add(id);
    } else if (r.Type !== CLUSTER) {throw new MapperError(`${id}: resource type ${r.Type} is not mapped`);}
  }
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (r.Type !== CLUSTER) continue;
    const d = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    for (const x of d) if (typeof x !== 'string' || !resources[x]) throw new MapperError(`${id}.DependsOn: ${JSON.stringify(x)} is not a resource`);
    deps.set(id, d.filter((x: string) => resources[x].Type === CLUSTER));
    calls.set(id, mapCluster(r.Properties, id, secrets));
  }
  if (!calls.size) throw new MapperError(`no ${CLUSTER}`);
  // DependsOn の順（トポロジカル順、同じ段は論理 ID 順）
  const out: ClusterCall[] = [];
  const done = new Set<string>();
  while (done.size < calls.size) {
    const ready = [...calls.keys()].filter((id) => !done.has(id) && deps.get(id)!.every((x) => done.has(x)));
    if (!ready.length) throw new MapperError('DependsOn has a cycle');
    for (const id of ready) { out.push(calls.get(id)!); done.add(id); }
  }
  return out;
}

/** 書かれたクラスター名 -> 送る名前（英字と数字だけ乱数に替える）。 */
export function nameMap(calls: readonly ClusterCall[]): Map<string, string> {
  const m = new Map<string, string>();
  for (const c of calls) {
    const n = c.input.clusterName;
    if (typeof n === 'string' && !m.has(n)) m.set(n, rerandomize(n));
  }
  return m;
}

// ---------------------------------------------------------------- round trip

const CASELESS = new Set(['preferredMaintenanceWindow', 'preferredBackupWindow']);
const UNORDERED = new Set(['subnetIds', 'vpcSecurityGroupIds']);
const NOT_ECHOED = new Set(['adminUserPassword', 'tags']);

/** 送った入力のうち、GetCluster が違う値で返した（または返さなかった）項目。 */
export function roundTrip(input: Record<string, unknown>, got: any, tags: Record<string, string> | undefined, at = ''): string[] {
  const out: string[] = [];
  const c = (x: unknown) => JSON.stringify(canonicalJson(x));
  for (const [k, v] of Object.entries(input)) {
    if (NOT_ECHOED.has(k)) continue;
    const g = got?.[k];
    if (g === undefined) { out.push(`${at}${k}: missing in GetCluster response`); continue; }
    let same: boolean;
    if (CASELESS.has(k) && typeof v === 'string' && typeof g === 'string') same = v.toLowerCase() === g.toLowerCase();
    else if (UNORDERED.has(k) && Array.isArray(v) && Array.isArray(g)) same = c([...v].sort()) === c([...g].sort());
    else same = c(v) === c(g);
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

const clientCache = new WeakMap<EmulatorConnection, DocDBElasticClient>();
function client(conn: EmulatorConnection): DocDBElasticClient {
  let c = clientCache.get(conn);
  if (!c) {
    c = new DocDBElasticClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const notFound = (e: any) => /NotFound/.test(String(e?.name ?? e?.Code ?? ''));
const TRANSITIONAL = new Set(['CREATING', 'UPDATING', 'MODIFYING', 'DELETING', 'STARTING', 'STOPPING', 'SCALING', 'MAINTENANCE', 'UPGRADING']);

async function settle(c: DocDBElasticClient, arn: string): Promise<{ status?: string; got?: any }> {
  for (let i = 0; i < 300; i++) {
    const got = (await c.send(new GetClusterCommand({ clusterArn: arn }))).cluster;
    const status = got?.status;
    if (status === undefined || !TRANSITIONAL.has(status)) return { status, got };
    await sleep(200);
  }
  return { status: 'CREATING' };
}

/** 消して、消えるまで待つ（名前はアカウントで一意なので、残すと後の変異体が ConflictException になる）。 */
async function remove(c: DocDBElasticClient, arn: string): Promise<void> {
  await settle(c, arn).catch(() => undefined);
  for (let i = 0; ; i++) {
    try {
      await c.send(new DeleteClusterCommand({ clusterArn: arn }));
      break;
    } catch (e) {
      if (notFound(e)) return;
      if (i >= 50) throw e;
      await sleep(200);
    }
  }
  for (let i = 0; i < 300; i++) {
    try {
      await c.send(new GetClusterCommand({ clusterArn: arn }));
    } catch (e) {
      if (notFound(e)) return;
    }
    await sleep(200);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let calls: ClusterCall[];
  try {
    calls = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = client(conn);
  const names = nameMap(calls);
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  try {
    const created: { call: ClusterCall; arn: string; send: Record<string, unknown> }[] = [];
    for (const r of calls) {
      const send = clone(r.input);
      if (typeof send.clusterName === 'string') send.clusterName = names.get(send.clusterName) ?? send.clusterName;
      let arn: string;
      try {
        arn = String((await c.send(new CreateClusterCommand({ ...send, clientToken: randomBytes(8).toString('hex') } as any))).cluster?.clusterArn);
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`create ${r.logicalId}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        if (/ServiceQuotaExceeded|this emulator holds at most/.test(`${se.code} ${se.message}`)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
      }
      cleanup.push(() => remove(c, arn));
      let s: { status?: string };
      try {
        s = await settle(c, arn);
      } catch (e) {
        return fail('get', e);
      }
      if (s.status !== 'ACTIVE') {
        if (s.status === 'CREATING') return { outcome: 'inconclusive', stage: 'settle', errorCode: 'CREATING', errorMessage: 'still creating after 60 s' };
        return { outcome: 'rejected', errorCode: `status:${s.status}`, errorMessage: String(s.status) };
      }
      created.push({ call: r, arn, send });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        const got = (await c.send(new GetClusterCommand({ clusterArn: x.arn }))).cluster;
        const tags = x.send.tags ? (await c.send(new ListTagsForResourceCommand({ resourceArn: x.arn }))).tags : undefined;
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

const clusterIds = (template: any): string[] => Object.keys(template?.Resources ?? {}).sort()
  .filter((id) => template.Resources[id]?.Type === CLUSTER);

/** 変異の対象: pass と fail でプロパティが違う最初のクラスター、無ければ論理 ID 順で最初のクラスター。 */
export function targetOf(pass: any, fail?: any): string {
  const ids = clusterIds(pass);
  if (!ids.length) throw new MapperError(`no ${CLUSTER}`);
  if (fail) {
    const diff = ids.find((id) => fail.Resources?.[id]?.Type === CLUSTER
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
  AuthType: ['PLAIN_TEXT', 'SECRET_ARN', 'plain_text', 'IAM'],
  ShardCapacity: [1, 2, 4, 6, 8, 16, 32, 64, 128],
};
const NUMBERS: Record<string, number[]> = {
  ShardCount: [0, 1, 2, 32, 33],
  ShardInstanceCount: [0, 1, 2, 16, 17],
  BackupRetentionPeriod: [0, 1, 35, 36],
};
const WINDOWS: Record<string, string[]> = {
  PreferredBackupWindow: ['03:00-03:30', '03:00-03:29', '23:45-00:15', '03:00-04:00', '3:00-4:00', '03:00-03:00', '25:00-26:00', '03:00', 'sun:03:00-sun:04:00', ''],
  PreferredMaintenanceWindow: ['sun:05:00-sun:05:30', 'sun:05:00-sun:05:29', 'sat:23:45-sun:00:15', 'sun:03:00-sun:04:00', 'Sun:05:00-Sun:06:00',
    'xyz:05:00-sun:06:00', '05:00-06:00', 'sun:05:00-mon:06:00', 'sun:05:00-sun:04:00', ''],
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
    const enums = ENUMS[key];
    const windows = WINDOWS[key];
    const numbers = NUMBERS[key];
    if (typeof v === 'number') for (const n of new Set([...numberSamples(v), ...(numbers ?? [])])) if (n !== v) yield ['number', setAt(base, at, n)];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (windows) for (const w of windows) if (w !== v) yield ['window', setAt(base, at, w)];
    if (typeof v === 'string' && v !== '' && !enums && !windows) yield ['empty-string', setAt(base, at, '')];
  }
}

function* gDuplicates(base: P): Gen {
  for (const [at, v] of nodes(base)) if (Array.isArray(v) && v.length) yield ['duplication', setAt(base, at, [...v, v[0]])];
}

function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

const CLUSTER_NAMES = ['a'.repeat(50), 'a'.repeat(51), 'a--b', 'a-', '-a', '1a', 'a b', 'a_b', 'A-B9', 'テスト'];
const USERNAMES = ['a', 'a'.repeat(63), 'a'.repeat(64), 'admin', 'serviceadmin', 'root', 'a_b', 'a-b', 'A1', ''];
const PASSWORDS = ['a'.repeat(7), 'a'.repeat(8), 'a'.repeat(99), 'a'.repeat(100), 'bench@pass1', 'bench/pass1', 'bench"pass1', 'bench pass1', 'bench\'pass1', 'bench\\pass1'];

function* gNames(base: P): Gen {
  if ('ClusterName' in base) for (const n of CLUSTER_NAMES) yield ['name', { ...clone(base), ClusterName: n }];
  if ('AdminUserName' in base) for (const n of USERNAMES) yield ['admin-username', { ...clone(base), AdminUserName: n }];
  if ('AdminUserPassword' in base) for (const n of PASSWORDS) yield ['password', { ...clone(base), AdminUserPassword: n }];
}

/** 項目を足す（pass に無いものを、よくある値で）。 */
const ADDITIONS: Readonly<Record<string, unknown>> = {
  BackupRetentionPeriod: 7,
  PreferredBackupWindow: '03:00-03:30',
  PreferredMaintenanceWindow: 'sun:05:00-sun:05:30',
  ShardInstanceCount: 2,
  Tags: [{ Key: 'k', Value: 'v' }],
  KmsKeyId: 'alias/aws/rds',
};

function* gAdditions(base: P): Gen {
  for (const [k, v] of Object.entries(ADDITIONS)) if (!(k in base)) yield ['added', { ...clone(base), [k]: clone(v) }];
  // 同じ時刻にかかるバックアップとメンテナンスの時間帯
  yield ['window-overlap', { ...clone(base), PreferredBackupWindow: '05:00-05:30', PreferredMaintenanceWindow: 'sun:05:00-sun:05:30' }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames, gAdditions];

// ---------------------------------------------------------------- family

export const KNOWN_GAPS: KnownGap[] = [];

export const docdbelastic: ApiFamily = {
  name: 'docdbelastic',
  resourceTypes: [CLUSTER],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-docdbelastic-')).sort(),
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
    const base = clone(propsOf(pass, id));
    if (fail.Resources?.[id]?.Type === CLUSTER) for (const [k, p] of gFromFail(base, propsOf(fail, id))) yield [k, withProps(pass, id, p)];
    for (const g of GENERIC) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of clusterIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => Object.fromEntries(clusterIds(template).map((id) => [id, propsOf(template, id)])),
};
