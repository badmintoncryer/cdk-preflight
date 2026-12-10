/**
 * emulator-sweep の KMS キー ファミリー（AWS::KMS::Key -> CreateKey、AWS::KMS::ReplicaKey -> ReplicateKey、
 * AWS::KMS::Alias -> CreateAlias）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの KMS リソースを キー -> レプリカ -> エイリアス の順に
 * エミュレータで作り、読み戻して往復を確かめ、最後にエイリアスを消してキーの削除を予約する。どれか 1 つでも
 * サービスが拒否すれば rejected（どのリソースのどの呼び出しで止まったかは stage に書く）:
 *   - Key.KeySpec / KeyUsage / Origin / MultiRegion / Description / BypassPolicyLockoutSafetyCheck -> CreateKey の同名
 *     （KeyUsage が無ければ CloudFormation と同じく ENCRYPT_DECRYPT を送る。API 直叩きは非対称キーで必須にするが、
 *      CloudFormation はスキーマの既定値を送る。2026-12-09 実測）
 *   - Key.KeyPolicy（オブジェクトでも JSON 文字列でも）                -> CreateKey の Policy（詰めた JSON 文字列）
 *   - Key.Tags [{Key, Value}]                                          -> CreateKey の Tags [{TagKey, TagValue}]
 *   - Key.EnableKeyRotation: true (+ RotationPeriodInDays)             -> EnableKeyRotation（CreateKey の後）
 *   - Key.Enabled: false                                               -> DisableKey（最後に）
 *   - Key.PendingWindowInDays                                          -> 削除時の待ち日数だけ。作成の判定には効かないので
 *                                                                          API 入力に載せない（後片付けは常に 7 日）
 *   - ReplicaKey.PrimaryKeyArn                                         -> ReplicateKey の KeyId。ReplicaRegion はスタックの
 *                                                                          リージョン（us-east-1）。リクエストは主キーの
 *                                                                          リージョン（ARN から読む。読めなければ us-east-1）へ
 *   - ReplicaKey.KeyPolicy / Description / Tags / Enabled               -> ReplicateKey の Policy / Description / Tags、DisableKey
 *   - Alias.AliasName / TargetKeyId                                     -> CreateAlias の同名
 * 参照: Ref <Key>（キー ID）、Fn::GetAtt [<Key>, Arn | KeyId]、Ref <ReplicaKey>（キー ID）、Fn::GetAtt [<ReplicaKey>, Arn | KeyId]
 * はトークンにして、call が作ったキーの値に置き換える。Ref / Fn::Sub の擬似パラメータ（AWS::AccountId / Region / Partition /
 * URLSuffix）は解決する（アカウントはエミュレータのもの）。それ以外の組み込み関数、未知のプロパティ、KMS 以外のリソースは
 * MapperError（黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。
 * RotationPeriodInDays だけを書いて EnableKeyRotation が true でないものも MapperError（呼ぶ API が無い）。
 */
// scripts/ は開発時だけ走る（client-kms は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateAliasCommand,
  CreateKeyCommand,
  DeleteAliasCommand,
  DescribeKeyCommand,
  DisableKeyCommand,
  EnableKeyRotationCommand,
  GetKeyPolicyCommand,
  GetKeyRotationStatusCommand,
  KMSClient,
  ListAliasesCommand,
  ListResourceTagsCommand,
  ReplicateKeyCommand,
  ScheduleKeyDeletionCommand,
} from '@aws-sdk/client-kms';
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- mapper

export const KEY_TYPE = 'AWS::KMS::Key';
export const REPLICA_TYPE = 'AWS::KMS::ReplicaKey';
export const ALIAS_TYPE = 'AWS::KMS::Alias';
const REGION = 'us-east-1';

/** エミュレータのアカウント ID に置き換えるトークン。 */
export const ACCOUNT_TOKEN = '${cdkpf:account}';
/** 作ったキーの値に置き換えるトークン。 */
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
export const keyIdToken = (id: string) => `\${cdkpf:keyid:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(arn|keyid):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean literal: ${JSON.stringify(v)}`);
}

function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

const PSEUDO: Record<string, string> = { 'AWS::AccountId': ACCOUNT_TOKEN, 'AWS::Region': REGION, 'AWS::Partition': 'aws', 'AWS::URLSuffix': 'amazonaws.com' };
const KMS_TYPES = [KEY_TYPE, REPLICA_TYPE];

/** 値の中の組み込み関数を解決する（擬似パラメータとテンプレートの KMS キーへの参照だけ）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const isKey = (id: unknown): id is string => typeof id === 'string' && KMS_TYPES.includes(resources[id]?.Type);
  if (keys.length === 1 && keys[0] === 'Ref') {
    const r = v.Ref;
    if (typeof r === 'string' && PSEUDO[r] !== undefined) return PSEUDO[r];
    if (isKey(r)) return keyIdToken(r);
    throw new MapperError(`${where}: Ref ${JSON.stringify(r)} is not a pseudo parameter or a KMS key of the template`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const g = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(g) ? g : typeof g === 'string' ? g.split('.') : [];
    if (isKey(id) && attr === 'Arn') return arnToken(id);
    if (isKey(id) && attr === 'KeyId') return keyIdToken(id);
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(g)} is not the Arn or KeyId of a KMS key of the template`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub' && typeof v['Fn::Sub'] === 'string') {
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      if (isKey(id) && attr === undefined) return keyIdToken(id);
      if (isKey(id) && attr === 'Arn') return arnToken(id);
      if (isKey(id) && attr === 'KeyId') return keyIdToken(id);
      throw new MapperError(`${where}: Fn::Sub references \${${name}}, not a pseudo parameter or a KMS key of the template`);
    });
  }
  const intrinsic = keys.find((k) => k === 'Ref' || k.startsWith('Fn::'));
  if (intrinsic) throw new MapperError(`${where}: ${intrinsic} cannot be resolved by the mapper`);
  return Object.fromEntries(keys.map((k) => [k, resolveValue(v[k], resources, `${where}.${k}`)]));
}

function literal(v: unknown, resources: Record<string, any>, where: string): string {
  const r = resolveValue(v, resources, where);
  if (typeof r === 'string') return r;
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

/** KeyPolicy（オブジェクトでも JSON 文字列でも）を詰めた JSON 文字列に。文字列は JSON として読めればそのまま詰め直す。 */
export function policyString(v: unknown, resources: Record<string, any>, where: string): string {
  if (typeof v === 'string') {
    try {
      return JSON.stringify(JSON.parse(v));
    } catch {
      return v; // JSON でない文字列はそのまま送る（判定はサービスに任せる）
    }
  }
  if (!isObj(v)) throw new MapperError(`${where}: not an object or a JSON string`);
  return JSON.stringify(resolveValue(v, resources, where));
}

function tags(v: unknown, resources: Record<string, any>, where: string): { TagKey: string; TagValue: string }[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((t, i) => {
    const w = `${where}[${i}]`;
    if (!isObj(t)) throw new MapperError(`${w}: not an object`);
    only(t, ['Key', 'Value'], w);
    return { TagKey: literal(t.Key, resources, `${w}.Key`), TagValue: literal(t.Value, resources, `${w}.Value`) };
  });
}

export interface MappedKey {
  /** CreateKey の入力（Policy の中のアカウントはトークン）。 */
  readonly create: Record<string, unknown>;
  /** EnableKeyRotation を呼ぶなら、その RotationPeriodInDays（undefined = 既定）。 */
  readonly rotation?: { RotationPeriodInDays?: number };
  /** Enabled: false なら DisableKey。 */
  readonly disable?: true;
}

const KEY_FIELDS = ['BypassPolicyLockoutSafetyCheck', 'Description', 'EnableKeyRotation', 'Enabled', 'KeyPolicy', 'KeySpec', 'KeyUsage',
  'MultiRegion', 'Origin', 'PendingWindowInDays', 'RotationPeriodInDays', 'Tags'];

export function mapKey(props: unknown, resources: Record<string, any> = {}, where = 'Properties'): MappedKey {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${where}: not an object`);
  only(p, KEY_FIELDS, where);
  const create: Record<string, unknown> = {};
  for (const k of ['KeySpec', 'KeyUsage', 'Origin', 'Description'] as const) {
    if (p[k] !== undefined) create[k] = literal(p[k], resources, `${where}.${k}`);
  }
  // CloudFormation sends its schema default KeyUsage ENCRYPT_DECRYPT when the template omits it, while
  // CreateKey itself requires KeyUsage for every non-symmetric key (2026-12-09 us-east-1, CreateKey
  // KeySpec HMAC_256 alone: "You must specify a KeyUsage value for all KMS keys except for symmetric
  // encryption keys."; through CloudFormation the same omission says "KeyUsage ENCRYPT_DECRYPT is not
  // compatible with KeySpec HMAC_256" and RSA_2048 alone reaches CREATE_COMPLETE, pf-kms-key-spec-usage #474)
  if (create.KeyUsage === undefined) create.KeyUsage = 'ENCRYPT_DECRYPT';
  if (p.MultiRegion !== undefined) create.MultiRegion = bool(p.MultiRegion, `${where}.MultiRegion`);
  if (p.BypassPolicyLockoutSafetyCheck !== undefined) create.BypassPolicyLockoutSafetyCheck = bool(p.BypassPolicyLockoutSafetyCheck, `${where}.BypassPolicyLockoutSafetyCheck`);
  if (p.KeyPolicy !== undefined) create.Policy = policyString(p.KeyPolicy, resources, `${where}.KeyPolicy`);
  if (p.Tags !== undefined) create.Tags = tags(p.Tags, resources, `${where}.Tags`);
  if (p.PendingWindowInDays !== undefined) int(p.PendingWindowInDays, `${where}.PendingWindowInDays`);
  const rotate = p.EnableKeyRotation !== undefined && bool(p.EnableKeyRotation, `${where}.EnableKeyRotation`);
  let rotation: MappedKey['rotation'];
  if (rotate) {
    rotation = p.RotationPeriodInDays === undefined ? {} : { RotationPeriodInDays: int(p.RotationPeriodInDays, `${where}.RotationPeriodInDays`) };
  } else if (p.RotationPeriodInDays !== undefined) {
    throw new MapperError(`${where}.RotationPeriodInDays: without EnableKeyRotation: true there is no API call to send it with`);
  }
  const disable = p.Enabled !== undefined && !bool(p.Enabled, `${where}.Enabled`);
  return { create, ...(rotation ? { rotation } : {}), ...(disable ? { disable: true as const } : {}) };
}

export interface MappedReplica {
  /** ReplicateKey の KeyId（トークンかリテラル）。 */
  readonly primary: string;
  /** ReplicateKey の残りの入力（ReplicaRegion 以外）。 */
  readonly replicate: Record<string, unknown>;
  readonly disable?: true;
}

export function mapReplica(props: unknown, resources: Record<string, any> = {}, where = 'Properties'): MappedReplica {
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  only(props, ['Description', 'Enabled', 'KeyPolicy', 'PendingWindowInDays', 'PrimaryKeyArn', 'Tags'], where);
  if (props.PrimaryKeyArn === undefined) throw new MapperError(`${where}.PrimaryKeyArn: missing`);
  const replicate: Record<string, unknown> = {};
  if (props.Description !== undefined) replicate.Description = literal(props.Description, resources, `${where}.Description`);
  if (props.KeyPolicy !== undefined) replicate.Policy = policyString(props.KeyPolicy, resources, `${where}.KeyPolicy`);
  if (props.Tags !== undefined) replicate.Tags = tags(props.Tags, resources, `${where}.Tags`);
  if (props.PendingWindowInDays !== undefined) int(props.PendingWindowInDays, `${where}.PendingWindowInDays`);
  const disable = props.Enabled !== undefined && !bool(props.Enabled, `${where}.Enabled`);
  return { primary: literal(props.PrimaryKeyArn, resources, `${where}.PrimaryKeyArn`), replicate, ...(disable ? { disable: true as const } : {}) };
}

export interface MappedAlias { readonly AliasName: string; readonly TargetKeyId: string }

export function mapAlias(props: unknown, resources: Record<string, any> = {}, where = 'Properties'): MappedAlias {
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  only(props, ['AliasName', 'TargetKeyId'], where);
  if (props.AliasName === undefined || props.TargetKeyId === undefined) throw new MapperError(`${where}: AliasName and TargetKeyId are required`);
  return { AliasName: literal(props.AliasName, resources, `${where}.AliasName`), TargetKeyId: literal(props.TargetKeyId, resources, `${where}.TargetKeyId`) };
}

export interface KmsPlan {
  readonly keys: Record<string, MappedKey>;
  readonly replicas: Record<string, MappedReplica>;
  readonly aliases: Record<string, MappedAlias>;
}

const tokensIn = (s: string): string[] => [...s.matchAll(TOKEN_RE)].map((m) => m[2]);

export function plan(template: any): KmsPlan {
  const resources: Record<string, any> = template?.Resources ?? {};
  if (!isObj(resources) || !Object.keys(resources).length) throw new MapperError('no Resources');
  const out: { keys: Record<string, MappedKey>; replicas: Record<string, MappedReplica>; aliases: Record<string, MappedAlias> } = { keys: {}, replicas: {}, aliases: {} };
  for (const [id, r] of Object.entries<any>(resources)) {
    if (!isObj(r)) throw new MapperError(`Resources.${id}: not an object`);
    only(r, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], `Resources.${id}`);
    const w = `Resources.${id}.Properties`;
    if (r.Type === KEY_TYPE) out.keys[id] = mapKey(r.Properties, resources, w);
    else if (r.Type === REPLICA_TYPE) out.replicas[id] = mapReplica(r.Properties, resources, w);
    else if (r.Type === ALIAS_TYPE) out.aliases[id] = mapAlias(r.Properties, resources, w);
    else throw new MapperError(`Resources.${id}: type ${r.Type} is not part of the KMS family`);
  }
  // キーのポリシー・タグはレプリカを指せない（キーはレプリカより先に作る）
  for (const [id, k] of Object.entries(out.keys)) {
    const refs = tokensIn(JSON.stringify(k.create));
    if (refs.length) throw new MapperError(`Resources.${id}: refers to ${refs.join(', ')}; a key cannot depend on another KMS resource here`);
  }
  for (const [id, r] of Object.entries(out.replicas)) {
    const refs = tokensIn(JSON.stringify(r)).filter((x) => !(x in out.keys));
    if (refs.length) throw new MapperError(`Resources.${id}: refers to ${refs.join(', ')}; a replica can depend only on AWS::KMS::Key`);
  }
  return out;
}

export const toApiInput = (template: any): unknown => {
  const p = plan(template);
  return {
    keys: p.keys,
    ...(Object.keys(p.replicas).length ? { replicas: p.replicas } : {}),
    ...(Object.keys(p.aliases).length ? { aliases: p.aliases } : {}),
  };
};

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, Map<string, KMSClient>>();
function kms(conn: EmulatorConnection, region = REGION): KMSClient {
  let m = clients.get(conn);
  if (!m) { m = new Map(); clients.set(conn, m); }
  let c = m.get(region);
  if (!c) {
    c = new KMSClient({ ...clientConfig(conn), region });
    localOnly(c, new URL(conn.endpoint).hostname);
    m.set(region, c);
  }
  return c;
}

const accounts = new WeakMap<EmulatorConnection, Promise<string>>();
function accountOf(conn: EmulatorConnection): Promise<string> {
  let a = accounts.get(conn);
  if (!a) {
    a = (async () => {
      const sts = new STSClient(clientConfig(conn));
      localOnly(sts, new URL(conn.endpoint).hostname);
      const account = (await sts.send(new GetCallerIdentityCommand({}))).Account;
      if (!account || !/^\d{12}$/.test(account)) throw new Error(`emulator-sweep: cannot read the emulator account (${account})`);
      return account;
    })();
    accounts.set(conn, a);
  }
  return a;
}

/**
 * エミュレータ 1.0.1111 は KMS キーを全リージョン合わせて 500 個までしか持たない（ScheduleKeyDeletion 済みのキーも数え、
 * 再起動まで減らない。2026-12-09 実測: "this emulator holds at most 500 KMS keys."）。満杯の答えは inconclusive にする。
 * 1 回の sweep で 500 を超えるので、変異体を分けてエミュレータを再起動しながら回す（再起動で資格情報と CA も変わるので、
 * 再起動ごとに emulator-sweep を起動し直す）。
 */
export const EMULATOR_KEY_QUOTA = /this emulator holds at most \d+ KMS keys/;

interface Made { readonly keyId: string; readonly arn: string; readonly region: string }

/** トークンを作ったキーの値に、アカウントのトークンをエミュレータのアカウントに置き換える。 */
export function substitute(s: string, account: string, made: Readonly<Record<string, Made>>): string {
  return s.split(ACCOUNT_TOKEN).join(account).replace(TOKEN_RE, (m, kind: string, id: string) => {
    const k = made[id];
    if (!k) return m;
    return kind === 'arn' ? k.arn : k.keyId;
  });
}

const deep = <T>(v: T, f: (s: string) => string): T => JSON.parse(JSON.stringify(v), (_k, x) => (typeof x === 'string' ? f(x) : x));

/** ARN のリージョン（読めなければスタックのリージョン）。 */
export function regionOfKey(keyId: string): string {
  const m = /^arn:[^:]+:kms:([a-z0-9-]+):/.exec(keyId);
  return m ? m[1] : REGION;
}

/** 送ったタグがすべて戻ったか（順序は見ない）。 */
function tagMismatches(sent: { TagKey: string; TagValue: string }[] | undefined, got: { TagKey?: string; TagValue?: string }[] | undefined, at: string): string[] {
  if (!sent) return [];
  const m = new Map((got ?? []).map((t) => [t.TagKey, t.TagValue]));
  return sent.filter((t) => m.get(t.TagKey) !== t.TagValue).map((t) => `${at}Tags.${t.TagKey}: missing or different in ListResourceTags`);
}

/** 要素 1 つのリストを要素そのものに（KMS もエミュレータも ["*"] を "*" として返す・数える）。 */
export function collapseSingletons(v: unknown): unknown {
  if (Array.isArray(v)) return v.length === 1 ? collapseSingletons(v[0]) : v.map(collapseSingletons);
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, collapseSingletons(x)]));
  return v;
}

function policyMismatches(sent: string | undefined, got: string | undefined, at: string): string[] {
  if (sent === undefined) return [];
  let a: unknown;
  let b: unknown;
  try { a = JSON.parse(sent); } catch { return []; }
  try { b = JSON.parse(got ?? ''); } catch { return [`${at}Policy: GetKeyPolicy returned no JSON`]; }
  return subsetMismatches(canonicalJson(collapseSingletons(a)), canonicalJson(collapseSingletons(b)), `${at}Policy.`);
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let p: KmsPlan;
  try {
    p = plan(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  let account: string;
  try {
    account = await accountOf(conn);
  } catch (e) {
    return fail('account', e);
  }
  const made: Record<string, Made> = {};
  const aliases: string[] = [];
  const sub = <T>(v: T): T => deep(v, (s) => substitute(s, account, made));
  /** サービスの答え（拒否）なら rejected、それ以外は inconclusive。 */
  const step = async <T>(stage: string, f: () => Promise<T>): Promise<T | EmulatorOutcome> => {
    try {
      return await f();
    } catch (e) {
      const se = serviceError(e);
      if (!se) return fail(stage, e);
      if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      // エミュレータ全体で 500 キーまで（削除予約中のキーも数える）。満杯は入力の判定ではない
      if (EMULATOR_KEY_QUOTA.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-key-quota', errorCode: se.code, errorMessage: se.message };
      return { outcome: 'rejected', stage, errorCode: se.code, errorMessage: se.message };
    }
  };
  const isOutcome = (x: unknown): x is EmulatorOutcome => isObj(x) && typeof (x as any).outcome === 'string' && !('$metadata' in (x as any));
  const client = kms(conn);
  try {
    // ---- create
    for (const [id, k] of Object.entries(p.keys)) {
      const r = await step(`CreateKey ${id}`, () => client.send(new CreateKeyCommand(sub(k.create) as any)));
      if (isOutcome(r)) return r;
      const md = (r as any).KeyMetadata;
      made[id] = { keyId: md.KeyId, arn: md.Arn, region: REGION };
      if (k.rotation) {
        const x = await step(`EnableKeyRotation ${id}`, () => client.send(new EnableKeyRotationCommand({ KeyId: md.KeyId, ...k.rotation })));
        if (isOutcome(x)) return x;
      }
    }
    for (const [id, r] of Object.entries(p.replicas)) {
      const primary = sub(r.primary);
      const region = regionOfKey(primary);
      const x = await step(`ReplicateKey ${id}`, () => kms(conn, region).send(new ReplicateKeyCommand({ KeyId: primary, ReplicaRegion: REGION, ...sub(r.replicate) } as any)));
      if (isOutcome(x)) return x;
      const md = (x as any).ReplicaKeyMetadata;
      made[id] = { keyId: md.KeyId, arn: md.Arn, region: REGION };
    }
    for (const [id, a] of Object.entries(p.aliases)) {
      const input = sub(a);
      const x = await step(`CreateAlias ${id}`, () => client.send(new CreateAliasCommand(input)));
      if (isOutcome(x)) return x;
      aliases.push(input.AliasName);
    }
    for (const [id, k] of [...Object.entries(p.keys), ...Object.entries(p.replicas)]) {
      if (!k.disable) continue;
      const x = await step(`DisableKey ${id}`, () => client.send(new DisableKeyCommand({ KeyId: made[id].keyId })));
      if (isOutcome(x)) return x;
    }
    // ---- read back
    const mismatches: string[] = [];
    try {
      for (const [id, k] of Object.entries(p.keys)) {
        const at = `${id}.`;
        const keyId = made[id].keyId;
        const md: any = (await client.send(new DescribeKeyCommand({ KeyId: keyId }))).KeyMetadata ?? {};
        const { Policy, Tags, BypassPolicyLockoutSafetyCheck: _b, ...rest } = sub(k.create) as Record<string, any>;
        mismatches.push(...subsetMismatches(canonicalJson(rest), canonicalJson(md), at));
        if (k.disable && md.Enabled !== false) mismatches.push(`${at}Enabled: DisableKey sent, DescribeKey says ${md.Enabled}`);
        mismatches.push(...policyMismatches(Policy, (await client.send(new GetKeyPolicyCommand({ KeyId: keyId, PolicyName: 'default' }))).Policy, at));
        mismatches.push(...tagMismatches(Tags, (await client.send(new ListResourceTagsCommand({ KeyId: keyId }))).Tags, at));
        if (k.rotation) {
          const rs = await client.send(new GetKeyRotationStatusCommand({ KeyId: keyId }));
          if (rs.KeyRotationEnabled !== true) mismatches.push(`${at}KeyRotationEnabled: ${rs.KeyRotationEnabled}`);
          if (k.rotation.RotationPeriodInDays !== undefined && rs.RotationPeriodInDays !== k.rotation.RotationPeriodInDays) {
            mismatches.push(`${at}RotationPeriodInDays: submitted ${k.rotation.RotationPeriodInDays} != returned ${rs.RotationPeriodInDays}`);
          }
        }
      }
      for (const [id, r] of Object.entries(p.replicas)) {
        const at = `${id}.`;
        const md: any = (await client.send(new DescribeKeyCommand({ KeyId: made[id].arn }))).KeyMetadata ?? {};
        const { Policy, Tags, ...rest } = sub(r.replicate) as Record<string, any>;
        mismatches.push(...subsetMismatches(canonicalJson(rest), canonicalJson(md), at));
        if (md.MultiRegionConfiguration?.MultiRegionKeyType !== 'REPLICA') mismatches.push(`${at}MultiRegionKeyType: ${md.MultiRegionConfiguration?.MultiRegionKeyType}`);
        mismatches.push(...policyMismatches(Policy, (await client.send(new GetKeyPolicyCommand({ KeyId: made[id].arn, PolicyName: 'default' }))).Policy, at));
        mismatches.push(...tagMismatches(Tags, (await client.send(new ListResourceTagsCommand({ KeyId: made[id].arn }))).Tags, at));
      }
      if (aliases.length) {
        const listed = new Map<string, string | undefined>();
        let marker: string | undefined;
        do {
          const page = await client.send(new ListAliasesCommand({ Marker: marker }));
          for (const a of page.Aliases ?? []) listed.set(a.AliasName ?? '', a.TargetKeyId);
          marker = page.Truncated ? page.NextMarker : undefined;
        } while (marker);
        for (const [id, a] of Object.entries(p.aliases)) {
          const input = sub(a);
          const target = listed.get(input.AliasName);
          const want = Object.values(made).find((m) => m.keyId === input.TargetKeyId || m.arn === input.TargetKeyId)?.keyId ?? input.TargetKeyId;
          if (target === undefined) mismatches.push(`${id}.AliasName: ${input.AliasName} missing in ListAliases`);
          else if (target !== want && !input.TargetKeyId.endsWith(`/${target}`)) mismatches.push(`${id}.TargetKeyId: submitted ${input.TargetKeyId} != listed ${target}`);
        }
      }
    } catch (e) {
      return fail('get', e);
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const a of aliases) await client.send(new DeleteAliasCommand({ AliasName: a })).catch(() => undefined);
    // レプリカを先に（主キーはレプリカが残っていると削除を予約できない実装がありうる）
    const order = [...Object.keys(p.replicas), ...Object.keys(p.keys)].filter((id) => made[id]);
    for (const id of order) {
      await kms(conn, made[id].region).send(new ScheduleKeyDeletionCommand({ KeyId: made[id].arn, PendingWindowInDays: 7 })).catch(() => undefined);
    }
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするキー（テンプレートの最初の AWS::KMS::Key）。 */
export function keyIdOf(template: any): string | undefined {
  return Object.keys(template?.Resources ?? {}).find((k) => template.Resources[k]?.Type === KEY_TYPE);
}
const firstOf = (template: any, type: string): string | undefined => Object.keys(template?.Resources ?? {}).find((k) => template.Resources[k]?.Type === type);

type P = Record<string, any>;
type Gen = Iterable<readonly [string, P]>;

function propsOf(template: any, id: string): P {
  const p = template.Resources[id].Properties;
  return isObj(p) ? clone(p) : {};
}

function withProps(template: any, id: string, props: P): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

const set = (base: P, f: (p: P) => void): P => { const p = clone(base); f(p); return p; };

// ---------------------------------------------------------------- mutants

export const KEY_SPECS = ['SYMMETRIC_DEFAULT', 'RSA_2048', 'RSA_3072', 'RSA_4096', 'ECC_NIST_P256', 'ECC_NIST_P384', 'ECC_NIST_P521',
  'ECC_SECG_P256K1', 'ECC_NIST_EDWARDS25519', 'HMAC_224', 'HMAC_256', 'HMAC_384', 'HMAC_512', 'SM2', 'ML_DSA_44', 'ML_DSA_65', 'ML_DSA_87'];
export const KEY_USAGES = ['ENCRYPT_DECRYPT', 'SIGN_VERIFY', 'GENERATE_VERIFY_MAC', 'KEY_AGREEMENT'];
/** 各 KeySpec の正しい KeyUsage の 1 つ（他の項目の変異で使う）。 */
const USAGE_OF: Record<string, string> = {
  SYMMETRIC_DEFAULT: 'ENCRYPT_DECRYPT', RSA_2048: 'ENCRYPT_DECRYPT', RSA_3072: 'SIGN_VERIFY', RSA_4096: 'ENCRYPT_DECRYPT',
  ECC_NIST_P256: 'SIGN_VERIFY', ECC_NIST_P384: 'KEY_AGREEMENT', ECC_NIST_P521: 'SIGN_VERIFY', ECC_SECG_P256K1: 'SIGN_VERIFY',
  ECC_NIST_EDWARDS25519: 'SIGN_VERIFY', HMAC_224: 'GENERATE_VERIFY_MAC', HMAC_256: 'GENERATE_VERIFY_MAC', HMAC_384: 'GENERATE_VERIFY_MAC',
  HMAC_512: 'GENERATE_VERIFY_MAC', SM2: 'SIGN_VERIFY', ML_DSA_44: 'SIGN_VERIFY', ML_DSA_65: 'SIGN_VERIFY', ML_DSA_87: 'SIGN_VERIFY',
};
const ORIGINS = ['AWS_KMS', 'EXTERNAL', 'AWS_CLOUDHSM', 'EXTERNAL_KEY_STORE', 'aws_kms'];
const SPEC_SAMPLE = ['SYMMETRIC_DEFAULT', 'RSA_2048', 'ECC_NIST_P256', 'HMAC_256', 'ML_DSA_44', 'SM2'];

const ROOT = { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:root' };
const stmt = (over: P = {}): P => ({ Sid: 'root', Effect: 'Allow', Principal: { AWS: ROOT }, Action: 'kms:*', Resource: '*', ...over });
const without = (s: P, ...k: string[]): P => { const x = clone(s); for (const f of k) delete x[f]; return x; };
const doc = (...s: P[]): P => ({ Version: '2012-10-17', Statement: s });

/** キーポリシーの代表（文の形、主体、アクション、締め出し、文字種、大きさ）。 */
export const POLICIES: readonly unknown[] = [
  doc(stmt()),
  { Statement: [stmt()] },
  { Version: '2008-10-17', Statement: [stmt()] },
  { Version: '2012-10-18', Statement: [stmt()] },
  doc(),
  { Version: '2012-10-17', Statement: stmt() },
  { Version: '2012-10-17' },
  doc(stmt({ Effect: 'allow' })),
  doc(without(stmt(), 'Effect')),
  doc(without(stmt(), 'Principal')),
  doc(without(stmt(), 'Action')),
  doc(without(stmt(), 'Resource')),
  doc(without(stmt(), 'Sid')),
  doc(stmt(), without(stmt({ Sid: 'b', Action: 'kms:Encrypt' }), 'Principal')),
  doc(stmt({ Principal: '*' })),
  doc(stmt({ Principal: { AWS: '*' } })),
  doc(stmt({ Principal: { AWS: { Ref: 'AWS::AccountId' } } })),
  doc(stmt({ Principal: { AWS: '111122223333' } })),
  doc(stmt({ Principal: { AWS: 'arn:aws:iam::111122223333:root' } })),
  doc(stmt({ Principal: { AWS: 'cdkpf-user' } })),
  doc(stmt({ Principal: { AWS: [ROOT, 'cdkpf-user'] } })),
  doc(stmt({ Principal: { AWS: { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:role/cdkpf-missing-role' } } })),
  doc(stmt({ Principal: { AWS: { 'Fn::Sub': 'arn:${AWS::Partition}:sts::${AWS::AccountId}:assumed-role/r/s' } } })),
  doc(stmt({ Principal: { Service: 'logs.amazonaws.com' } })),
  doc(stmt(), stmt({ Sid: 'svc', Principal: { Service: 'logs.amazonaws.com' }, Action: 'kms:Encrypt' })),
  doc(stmt(), stmt({ Sid: 'svc', Principal: { Service: 'not a service' }, Action: 'kms:Encrypt' })),
  doc(stmt({ Principal: { Federated: 'cognito-identity.amazonaws.com' } })),
  doc(without(stmt({ NotPrincipal: { AWS: 'arn:aws:iam::111122223333:root' } }), 'Principal')),
  doc(stmt({ Action: 'kms:Encrypt' })),
  doc(stmt({ Action: 'kms:PutKeyPolicy' })),
  doc(stmt({ Action: ['kms:PutKeyPolicy', 'kms:Encrypt'] })),
  doc(stmt({ Action: 'kms:Put*' })),
  doc(stmt({ Action: '*' })),
  doc(stmt({ Action: 'kms:NoSuchAction' })),
  doc(stmt({ Action: 's3:GetObject' })),
  doc(stmt({ Action: [] })),
  doc(without(stmt({ NotAction: 'kms:Decrypt' }), 'Action')),
  doc(stmt({ Resource: 'arn:aws:kms:us-east-1:111122223333:key/x' })),
  doc(stmt({ Resource: ['*'] })),
  doc(stmt(), stmt({ Sid: 'deny', Effect: 'Deny', Action: 'kms:PutKeyPolicy' })),
  doc(stmt({ Effect: 'Deny' })),
  doc(stmt({ Sid: 'a b' })),
  doc(stmt({ Sid: 'Clé' })),
  doc(stmt({ Sid: '鍵' })),
  doc(stmt({ Sid: 'x' }), stmt({ Sid: 'x' })),
  doc(stmt({ Condition: { StringEquals: { 'kms:CallerAccount': { Ref: 'AWS::AccountId' } } } })),
  doc(stmt({ Condition: { NoSuchOperator: { 'aws:SourceArn': 'x' } } })),
  doc(stmt(), stmt({ Sid: 'big', Action: 'kms:Encrypt', Condition: { StringEquals: { 'aws:PrincipalTag/x': 'a'.repeat(32000) } } })),
  doc(stmt(), stmt({ Sid: 'big', Action: 'kms:Encrypt', Condition: { StringEquals: { 'aws:PrincipalTag/x': 'a'.repeat(33000) } } })),
  JSON.stringify(doc(stmt({ Principal: { AWS: '*' } }))),
  '{"Version":"2012-10-17","Statement":[',
];

function* gOmission(base: P): Gen {
  for (const k of Object.keys(base)) yield ['omission', set(base, (p) => delete p[k])];
}

function* gSpecUsage(base: P): Gen {
  for (const s of [...KEY_SPECS, 'symmetric_default', 'RSA_1024']) {
    for (const u of [undefined, ...KEY_USAGES]) {
      yield ['spec-usage', set(base, (p) => { p.KeySpec = s; if (u === undefined) delete p.KeyUsage; else p.KeyUsage = u; delete p.EnableKeyRotation; delete p.RotationPeriodInDays; })];
    }
  }
  for (const u of KEY_USAGES) yield ['usage-only', set(base, (p) => { delete p.KeySpec; p.KeyUsage = u; delete p.EnableKeyRotation; })];
}

function* gOrigin(base: P): Gen {
  for (const o of ORIGINS) {
    for (const s of [undefined, ...SPEC_SAMPLE]) {
      yield ['origin', set(base, (p) => {
        p.Origin = o;
        if (s === undefined) { delete p.KeySpec; delete p.KeyUsage; } else { p.KeySpec = s; p.KeyUsage = USAGE_OF[s]; }
        delete p.EnableKeyRotation; delete p.RotationPeriodInDays;
      })];
    }
    yield ['origin-multi-region', set(base, (p) => { p.Origin = o; p.MultiRegion = true; })];
  }
}

function* gRotation(base: P): Gen {
  for (const s of [undefined, ...SPEC_SAMPLE]) {
    for (const o of [undefined, 'EXTERNAL']) {
      yield ['rotation', set(base, (p) => {
        p.EnableKeyRotation = true;
        delete p.RotationPeriodInDays;
        if (s === undefined) { delete p.KeySpec; delete p.KeyUsage; } else { p.KeySpec = s; p.KeyUsage = USAGE_OF[s]; }
        if (o === undefined) delete p.Origin; else p.Origin = o;
      })];
    }
  }
  for (const d of [89, 90, 365, 2560, 2561, 0]) {
    yield ['rotation-period', set(base, (p) => { p.EnableKeyRotation = true; p.RotationPeriodInDays = d; delete p.KeySpec; delete p.KeyUsage; delete p.Origin; })];
  }
  yield ['rotation', set(base, (p) => { p.EnableKeyRotation = false; })];
  yield ['rotation', set(base, (p) => { p.EnableKeyRotation = true; p.MultiRegion = true; delete p.KeySpec; delete p.KeyUsage; delete p.Origin; })];
  yield ['rotation', set(base, (p) => { p.EnableKeyRotation = true; p.Enabled = false; delete p.KeySpec; delete p.KeyUsage; delete p.Origin; })];
}

function* gMisc(base: P): Gen {
  for (const s of SPEC_SAMPLE) yield ['multi-region', set(base, (p) => { p.MultiRegion = true; p.KeySpec = s; p.KeyUsage = USAGE_OF[s]; delete p.EnableKeyRotation; })];
  yield ['enabled', set(base, (p) => { p.Enabled = false; })];
  yield ['enabled', set(base, (p) => { p.Enabled = true; })];
  for (const d of ['', 'd', 'a'.repeat(8192), 'a'.repeat(8193), 'テスト']) yield ['description', set(base, (p) => { p.Description = d; })];
  const tagSets: unknown[] = [
    [], [{ Key: 'k', Value: 'v' }], [{ Key: 'k', Value: '' }], [{ Key: '', Value: 'v' }], [{ Key: 'k', Value: 'a' }, { Key: 'k', Value: 'b' }],
    [{ Key: 'aws:x', Value: 'v' }], [{ Key: 'a'.repeat(128), Value: 'v' }], [{ Key: 'a'.repeat(129), Value: 'v' }],
    [{ Key: 'k', Value: 'a'.repeat(256) }], [{ Key: 'k', Value: 'a'.repeat(257) }],
    Array.from({ length: 50 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })), Array.from({ length: 51 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })),
  ];
  for (const t of tagSets) yield ['tags', set(base, (p) => { p.Tags = t; })];
}

function* gPolicy(base: P): Gen {
  for (const d of POLICIES) {
    yield ['policy-document', set(base, (p) => { p.KeyPolicy = d; delete p.BypassPolicyLockoutSafetyCheck; })];
  }
  // 締め出し: 安全チェックを外したときと外さないとき
  for (const d of [doc(stmt({ Action: 'kms:Encrypt' })), doc(stmt({ Principal: { AWS: 'arn:aws:iam::111122223333:root' } })), doc(stmt()), doc(stmt({ Effect: 'Deny' }))]) {
    for (const b of [true, false]) yield ['policy-lockout-bypass', set(base, (p) => { p.KeyPolicy = d; p.BypassPolicyLockoutSafetyCheck = b; })];
  }
}

const KEY_GENS = [gOmission, gSpecUsage, gOrigin, gRotation, gMisc, gPolicy];

const ALIAS_NAMES = ['alias/cdkpf-x', 'alias/aws/cdkpf', 'alias/AWS/cdkpf', 'alias/Aws/x', 'alias/aws', 'alias/awsx', 'alias/a:b', 'alias/a b', 'alias/a_b-c/d',
  'alias/', 'alias/a', `alias/${'a'.repeat(250)}`, `alias/${'a'.repeat(251)}`, 'cdkpf-x', 'Alias/x', 'alias/テスト'];

function* aliasMutants(pass: any): Iterable<Mutant> {
  const aid = firstOf(pass, ALIAS_TYPE);
  if (!aid) return;
  const kid = keyIdOf(pass);
  const base = propsOf(pass, aid);
  for (const n of ALIAS_NAMES) yield ['alias-name', withProps(pass, aid, set(base, (p) => { p.AliasName = n; }))];
  const targets: unknown[] = [
    'alias/aws/s3', 'alias/cdkpf-missing', '11111111-1111-1111-1111-111111111111', 'mrk-11111111111111111111111111111111', '',
    { 'Fn::Sub': 'arn:${AWS::Partition}:kms:${AWS::Region}:${AWS::AccountId}:key/11111111-1111-1111-1111-111111111111' },
    { 'Fn::Sub': 'arn:${AWS::Partition}:kms:eu-west-1:${AWS::AccountId}:key/11111111-1111-1111-1111-111111111111' },
    { 'Fn::Sub': 'arn:${AWS::Partition}:kms:${AWS::Region}:111111111111:key/11111111-1111-1111-1111-111111111111' },
    { 'Fn::Sub': 'arn:${AWS::Partition}:kms:${AWS::Region}:${AWS::AccountId}:alias/aws/s3' },
  ];
  if (kid) targets.push({ Ref: kid }, { 'Fn::GetAtt': [kid, 'Arn'] }, { 'Fn::GetAtt': [kid, 'KeyId'] });
  for (const t of targets) yield ['alias-target', withProps(pass, aid, set(base, (p) => { p.TargetKeyId = t; }))];
  if (kid) {
    // 対象キーの状態（HMAC / 無効 / 外部）
    const kp = propsOf(pass, kid);
    const t2 = (f: (p: P) => void, kind: string): Mutant => [kind, withProps(withProps(pass, kid, set(kp, f)), aid, set(base, (p) => { p.TargetKeyId = { Ref: kid }; }))];
    yield t2((p) => { p.KeySpec = 'HMAC_256'; p.KeyUsage = 'GENERATE_VERIFY_MAC'; }, 'alias-target-key');
    yield t2((p) => { p.Enabled = false; }, 'alias-target-key');
    yield t2((p) => { p.Origin = 'EXTERNAL'; }, 'alias-target-key');
    // 同じ名前のエイリアスを 2 つ
    const t = clone(pass);
    t.Resources[`${aid}Dup`] = clone(t.Resources[aid]);
    yield ['alias-duplicate', t];
  }
}

function* replicaMutants(pass: any, fail: any): Iterable<Mutant> {
  for (const tpl of [pass, fail]) {
    const kid = keyIdOf(tpl);
    if (!kid) continue;
    const kp = propsOf(tpl, kid);
    const policy = doc(stmt());
    const primaries: unknown[] = [
      { 'Fn::GetAtt': [kid, 'Arn'] }, { Ref: kid }, 'mrk-11111111111111111111111111111111',
      'arn:aws:kms:us-west-2:111122223333:key/mrk-11111111111111111111111111111111',
      { 'Fn::Sub': 'arn:${AWS::Partition}:kms:us-west-2:${AWS::AccountId}:key/mrk-11111111111111111111111111111111' },
      { 'Fn::Sub': 'arn:${AWS::Partition}:kms:${AWS::Region}:${AWS::AccountId}:key/11111111-1111-1111-1111-111111111111' },
    ];
    for (const mr of [true, false]) {
      for (const pk of primaries) {
        const t = withProps(tpl, kid, set(kp, (p) => { p.MultiRegion = mr; }));
        t.Resources.CdkpfReplica = { Type: REPLICA_TYPE, Properties: { PrimaryKeyArn: pk, KeyPolicy: policy, PendingWindowInDays: 7 } };
        yield ['replica-primary', t];
      }
    }
    return;
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const S = 'pf-kms-';

export const kmsKey: ApiFamily = {
  name: 'kms-key',
  resourceTypes: [KEY_TYPE, REPLICA_TYPE, ALIAS_TYPE],
  selectRules: (ids) => ids.filter((id) => id.startsWith(S)).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const kid = keyIdOf(pass);
    if (kid) {
      const base = propsOf(pass, kid);
      for (const g of KEY_GENS) for (const [kind, p] of g(base)) yield [kind, withProps(pass, kid, p)];
    }
    yield* aliasMutants(pass);
    if (ruleId === `${S}replica-primary-arn`) yield* replicaMutants(pass, fail);
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of Object.keys(template.Resources ?? {})) {
      const props = propsOf(template, id);
      for (const k of Object.keys(props)) yield [`remove ${id}.${k}`, withProps(template, id, set(props, (p) => delete p[k]))];
      const kp = props.KeyPolicy;
      if (isObj(kp) && Array.isArray(kp.Statement)) {
        for (let i = 0; i < kp.Statement.length; i++) {
          if (kp.Statement.length > 1) yield [`remove ${id}.KeyPolicy.Statement[${i}]`, withProps(template, id, set(props, (p) => p.KeyPolicy.Statement.splice(i, 1)))];
          if (isObj(kp.Statement[i])) {
            for (const f of Object.keys(kp.Statement[i])) {
              yield [`remove ${id}.KeyPolicy.Statement[${i}].${f}`, withProps(template, id, set(props, (p) => delete p.KeyPolicy.Statement[i][f]))];
            }
          }
        }
      }
      if (Array.isArray(props.Tags) && props.Tags.length > 1) {
        for (let i = 0; i < props.Tags.length; i++) yield [`remove ${id}.Tags[${i}]`, withProps(template, id, set(props, (p) => p.Tags.splice(i, 1)))];
      }
      if (Object.keys(template.Resources).length > 1) {
        const t = clone(template);
        delete t.Resources[id];
        let ok = true;
        try { plan(t); } catch { ok = false; } // 参照が切れるものは外せない
        if (ok) yield [`remove resource ${id}`, t];
      }
    }
  },
  focus: (template) => toApiInput(template),
};
