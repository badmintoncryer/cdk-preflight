/**
 * emulator-sweep の Route 53 Profiles ファミリー（AWS::Route53Profiles::*）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの前提リソース（VPC・サブネット・セキュリティグループ・ロググループと
 * Route 53 Resolver のリソース: ファイアウォールのドメインリストとルールグループ、Resolver ルール、クエリログ設定ほか）は
 * Route 53 Resolver ファミリー（./route53resolver）の写像と作成をそのまま使ってエミュレータに作り、続けて Profiles を API で作る:
 *   Profile                    -> CreateProfile（ClientToken は呼び出しごとの乱数）、GetProfile / ListTagsForResource
 *   ProfileAssociation         -> AssociateProfile（COMPLETE まで待つ）、GetProfileAssociation
 *   ProfileResourceAssociation -> AssociateResourceToProfile（COMPLETE まで待つ）、GetProfileResourceAssociation
 * 待ちの末に止まった状態が COMPLETE でなければ拒否とみなす。前提リソースの作成で止まったら inconclusive（変異は Profiles の
 * リソースにしか掛けないので、そこで落ちるのは写像か前提の問題）。後片付けは逆順で、関連付けの解除は消えるまで待つ。
 * 呼び出しの前にエミュレータに残っている Profiles と Resolver のリソースを全部消す（このファミリーはエミュレータを専有する前提）。
 *
 * プロパティの名前と形は CloudFormation と API で同じ（PascalCase）。CloudFormation のレジストリスキーマ
 * （aws-route53profiles-*.json）と SDK のモデル（client-route53profiles 3.1192.0）を 2026-12-17 に突き合わせた。
 * CloudFormation だけにある読み取り専用の項目（Profile の ClientToken・Arn・Id・ShareStatus、ProfileAssociation の Arn・Id、
 * ProfileResourceAssociation の Id・ResourceType）は API の入力に無いので MapperError（黙って捨てない）。
 * 参照: Ref は Profile / 関連付けの Id、GetAtt は Profile の Id / Arn、関連付けの Id、リソース関連付けの ResourceType。
 * テンプレートの自アカウント（123456789012、sweep の preflight が注入する）はエミュレータの 000000000000 に読み替える。
 * Route 53 のホストゾーンと VPC エンドポイントはエミュレータに作らない（テンプレートにあれば MapperError）。
 */
import { randomBytes, randomUUID } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as r53p from '@aws-sdk/client-route53profiles';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import {
  clients as resolverClients, createPrereq, createResolver, gone, KIND_OF as RESOLVER_KIND_OF, mapPrereq, mapResolver,
  ORDER as RESOLVER_ORDER, replaceTokens, resolveValue, settle, Step, TOKEN, toShape, wipe as wipeResolver,
} from './route53resolver';

// ---------------------------------------------------------------- constants

const NS = 'AWS::Route53Profiles::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
/** テンプレートの自アカウント（sweep の preflight が注入する値）。 */
const TEMPLATE_ACCOUNT = '123456789012';

export type Kind = 'profile' | 'passoc' | 'rassoc';
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Profile`]: 'profile',
  [`${NS}ProfileAssociation`]: 'passoc',
  [`${NS}ProfileResourceAssociation`]: 'rassoc',
};
const PROFILE_TYPES = Object.keys(KIND_OF);
/** Ref / GetAtt で返せるもの（Ref は Id）。 */
export const EXTRA_ATTRS: Readonly<Record<string, readonly string[]>> = {
  [`${NS}Profile`]: ['Id', 'Arn'],
  [`${NS}ProfileAssociation`]: ['Id'],
  [`${NS}ProfileResourceAssociation`]: ['Id', 'ResourceType'],
};
/** 作る順（参照される側が先）。同じタイプの中は論理 ID 順。 */
const ORDER: readonly string[] = [...RESOLVER_ORDER, ...PROFILE_TYPES];
const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

const SCHEMA = (n: string) => (r53p as any)[`${n}$`];

export const localizeAccounts = (v: unknown): unknown => {
  if (typeof v === 'string') return v.split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);
  if (Array.isArray(v)) return v.map(localizeAccounts);
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, localizeAccounts(x)]));
  return v;
};

// ---------------------------------------------------------------- mapper

/** Profiles のリソース 1 つを API の入力に。名前は同じなので SDK のスキーマに沿って型を揃える。 */
export function mapProfiles(type: string, id: string, p: Record<string, any>): Step {
  const w = `${id}.Properties`;
  switch (KIND_OF[type]) {
    case 'profile':
      // ClientToken は CloudFormation の読み取り専用（ハンドラーが生成する）
      only(p, ['Name', 'Tags'], w);
      if (p.Name === undefined) throw new MapperError(`${w}: no Name`);
      return { id, type, input: toShape(p, SCHEMA('CreateProfileRequest'), w) as Record<string, any> };
    case 'passoc':
      only(p, ['ProfileId', 'ResourceId', 'Name', 'Tags', 'Priority'], w);
      for (const k of ['ProfileId', 'ResourceId', 'Name']) if (p[k] === undefined) throw new MapperError(`${w}: no ${k}`);
      return { id, type, input: toShape(p, SCHEMA('AssociateProfileRequest'), w) as Record<string, any> };
    case 'rassoc':
      only(p, ['ProfileId', 'ResourceArn', 'Name', 'ResourceProperties'], w);
      for (const k of ['ProfileId', 'ResourceArn', 'Name']) if (p[k] === undefined) throw new MapperError(`${w}: no ${k}`);
      return { id, type, input: toShape(p, SCHEMA('AssociateResourceToProfileRequest'), w) as Record<string, any> };
    default:
      throw new MapperError(`${id}: resource type ${type} is not mapped`);
  }
}

export interface ProfilesApiInput { readonly steps: Step[] }

export function toApiInput(template: any): ProfilesApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'], 'template');
  const res: Record<string, any> = template.Resources;
  const steps: Step[] = [];
  for (const id of Object.keys(res).sort()) {
    const r = res[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, TOP_FIELDS, id);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const type = String(r.Type);
    if (!ORDER.includes(type)) throw new MapperError(`${id}: resource type ${type} is not mapped`);
    const raw = r.Properties === undefined ? {} : r.Properties;
    if (!isObj(raw)) throw new MapperError(`${id}.Properties: not an object`);
    if (KIND_OF[type]) {
      const p = localizeAccounts(resolveValue(raw, res, `${id}.Properties`, EXTRA_ATTRS)) as Record<string, any>;
      steps.push(mapProfiles(type, id, p));
    } else {
      const p = resolveValue(raw, res, `${id}.Properties`, EXTRA_ATTRS) as Record<string, any>;
      steps.push(RESOLVER_KIND_OF[type] ? mapResolver(type, id, p) : { id, type, input: mapPrereq(id, type, p) });
    }
  }
  if (!steps.some((s) => KIND_OF[s.type])) throw new MapperError('no AWS::Route53Profiles resource');
  steps.sort((a, b) => ORDER.indexOf(a.type) - ORDER.indexOf(b.type) || a.id.localeCompare(b.id));
  return { steps };
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, r53p.Route53ProfilesClient>();
function profilesClient(conn: EmulatorConnection): r53p.Route53ProfilesClient {
  let c = clientCache.get(conn);
  if (!c) {
    c = new r53p.Route53ProfilesClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clientCache.set(conn, c);
  }
  return c;
}

const rid = () => `cdkpf-${randomBytes(8).toString('hex')}`;

/** 取りこぼしを全部消す（リソースの関連付け -> VPC の関連付け -> Profile）。 */
async function wipe(c: r53p.Route53ProfilesClient): Promise<void> {
  const q = <T>(p: Promise<T>) => p.catch(() => undefined);
  const profiles = (await c.send(new r53p.ListProfilesCommand({ MaxResults: 100 }))).ProfileSummaries ?? [];
  for (const p of profiles) {
    for (const a of (await q(c.send(new r53p.ListProfileResourceAssociationsCommand({ ProfileId: p.Id, MaxResults: 100 }))))?.ProfileResourceAssociations ?? []) {
      await q(c.send(new r53p.DisassociateResourceFromProfileCommand({ ProfileId: p.Id, ResourceArn: a.ResourceArn })));
      await q(gone(async () => (await c.send(new r53p.GetProfileResourceAssociationCommand({ ProfileResourceAssociationId: a.Id }))).ProfileResourceAssociation?.Status));
    }
  }
  for (const a of (await c.send(new r53p.ListProfileAssociationsCommand({ MaxResults: 100 }))).ProfileAssociations ?? []) {
    await q(c.send(new r53p.DisassociateProfileCommand({ ProfileId: a.ProfileId, ResourceId: a.ResourceId })));
    await q(gone(async () => (await c.send(new r53p.GetProfileAssociationCommand({ ProfileAssociationId: a.Id }))).ProfileAssociation?.Status));
  }
  for (const p of profiles) await q(c.send(new r53p.DeleteProfileCommand({ ProfileId: p.Id })));
}

/** 作って ID / ARN を values に入れ、片付けを積む。成功の状態でなければ拒否の理由を返す。 */
async function createProfiles(c: r53p.Route53ProfilesClient, kind: Kind, s: Step, input: Record<string, any>, values: Record<string, string>,
  cleanup: (() => Promise<unknown>)[]): Promise<{ key: string; bad?: string }> {
  const put = (attrs: Record<string, string | undefined>, ref: string) => {
    values[TOKEN.ref(s.id)] = ref;
    for (const [k, v] of Object.entries(attrs)) if (v !== undefined) values[TOKEN.att(s.id, k)] = v;
  };
  const status = async (get: () => Promise<{ Status?: string; StatusMessage?: string } | undefined>) => {
    let msg = '';
    const st = await settle(async () => { const x = await get(); msg = String(x?.StatusMessage ?? ''); return x?.Status; });
    return st === 'COMPLETE' ? undefined : `${s.id} ended in ${st}${msg ? `: ${msg}` : ''}`;
  };
  switch (kind) {
    case 'profile': {
      const x = (await c.send(new r53p.CreateProfileCommand({ ...(input as any), ClientToken: rid() }))).Profile!;
      const get = async () => (await c.send(new r53p.GetProfileCommand({ ProfileId: x.Id }))).Profile;
      cleanup.push(async () => {
        await c.send(new r53p.DeleteProfileCommand({ ProfileId: x.Id }));
        await gone(async () => (await get())?.Status);
      });
      put({ Id: x.Id, Arn: x.Arn }, x.Id!);
      return { key: x.Id!, bad: await status(get) };
    }
    case 'passoc': {
      const x = (await c.send(new r53p.AssociateProfileCommand(input as any))).ProfileAssociation!;
      const get = async () => (await c.send(new r53p.GetProfileAssociationCommand({ ProfileAssociationId: x.Id }))).ProfileAssociation;
      cleanup.push(async () => {
        await c.send(new r53p.DisassociateProfileCommand({ ProfileId: input.ProfileId, ResourceId: input.ResourceId }));
        await gone(async () => (await get())?.Status);
      });
      put({ Id: x.Id }, x.Id!);
      return { key: x.Id!, bad: await status(get) };
    }
    default: {
      const x = (await c.send(new r53p.AssociateResourceToProfileCommand(input as any))).ProfileResourceAssociation!;
      const get = async () => (await c.send(new r53p.GetProfileResourceAssociationCommand({ ProfileResourceAssociationId: x.Id }))).ProfileResourceAssociation;
      cleanup.push(async () => {
        await c.send(new r53p.DisassociateResourceFromProfileCommand({ ProfileId: input.ProfileId, ResourceArn: input.ResourceArn }));
        await gone(async () => (await get())?.Status);
      });
      put({ Id: x.Id, ResourceType: x.ResourceType }, x.Id!);
      return { key: x.Id!, bad: await status(get) };
    }
  }
}

/** ResourceProperties は JSON として比べる（サービスが空白やキー順を整えても同じとみなす）。 */
export function sameProperties(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  try {
    return JSON.stringify(canonicalJson(JSON.parse(String(a)))) === JSON.stringify(canonicalJson(JSON.parse(String(b))));
  } catch {
    return false;
  }
}

const tagMap = (tags: unknown): Record<string, string> => Object.fromEntries(((tags ?? []) as any[]).map((t) => [t.Key, t.Value ?? '']));

async function roundTrip(c: r53p.Route53ProfilesClient, kind: Kind, id: string, key: string, input: Record<string, any>): Promise<string[]> {
  const at = `${id}.`;
  const { Tags: tags, ResourceProperties: rp, ...rest } = input;
  const out: string[] = [];
  let got: any;
  if (kind === 'profile') got = (await c.send(new r53p.GetProfileCommand({ ProfileId: key }))).Profile;
  else if (kind === 'passoc') got = (await c.send(new r53p.GetProfileAssociationCommand({ ProfileAssociationId: key }))).ProfileAssociation;
  else got = (await c.send(new r53p.GetProfileResourceAssociationCommand({ ProfileResourceAssociationId: key }))).ProfileResourceAssociation;
  out.push(...subsetMismatches(canonicalJson(rest), canonicalJson(got ?? {}), at));
  if (rp !== undefined && !sameProperties(rp, got?.ResourceProperties)) out.push(`${at}ResourceProperties: submitted ${JSON.stringify(rp)} != returned ${JSON.stringify(got?.ResourceProperties)}`);
  if (tags !== undefined && kind === 'profile') {
    const t = await c.send(new r53p.ListTagsForResourceCommand({ ResourceArn: got?.Arn }));
    out.push(...subsetMismatches(tagMap(tags), t.Tags ?? {}, `${at}Tags.`));
  }
  return out;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: ProfilesApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = profilesClient(conn);
  const rcs = resolverClients(conn);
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
  try {
    await wipe(c);
    await wipeResolver(rcs.r);
  } catch (e) {
    return fail('wipe', e);
  }
  const cleanup: (() => Promise<unknown>)[] = [];
  const values: Record<string, string> = {};
  const names: Record<string, string> = {};
  const hex = randomBytes(4).toString('hex');
  for (const s of api.steps) names[TOKEN.name(s.id)] = `cdkpf-${s.id.toLowerCase().slice(0, 30)}-${hex}`;
  const stack = randomUUID();
  const created: { kind: Kind; id: string; key: string; input: Record<string, any> }[] = [];
  try {
    for (const s of api.steps) {
      let sent: Step;
      try {
        sent = replaceTokens(s, values, names, stack);
      } catch (e) {
        return fail(`tokens ${s.id}`, e);
      }
      const kind = KIND_OF[s.type];
      if (!kind) {
        const rk = RESOLVER_KIND_OF[s.type];
        try {
          if (rk) {
            const r = await createResolver(rcs.r, rk, s, sent, values, cleanup);
            if (r.bad) return { outcome: 'inconclusive', stage: `prereq ${s.type} ${s.id}`, errorCode: 'StatusFailed', errorMessage: r.bad };
          } else {
            await createPrereq(rcs, s, sent.input, values, cleanup);
          }
        } catch (e) {
          return fail(`prereq ${s.type} ${s.id}`, e);
        }
        continue;
      }
      let r: { key: string; bad?: string };
      try {
        r = await createProfiles(c, kind, s, sent.input, values, cleanup);
      } catch (e) {
        return reject(e, `create ${s.id}`);
      }
      if (r.bad) return { outcome: 'rejected', errorCode: 'StatusFailed', errorMessage: r.bad };
      created.push({ kind, id: s.id, key: r.key, input: sent.input });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        mismatches.push(...await roundTrip(c, x.kind, x.id, x.key, x.input));
      } catch (e) {
        return fail(`get ${x.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする Profiles のリソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined);
  const differs = (x: string) => JSON.stringify(rs[x]) !== JSON.stringify(fs[x]);
  return [...ids.filter(differs), ...ids.filter((x) => !differs(x))];
}

type P = Record<string, any>;
type PathT = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

const propsAt = (template: any, id: string): P => (isObj(template?.Resources?.[id]?.Properties) ? template.Resources[id].Properties : {});

function withProps(template: any, id: string, props: P): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

function leaves(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 8 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 8) return [];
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

// ---------------------------------------------------------------- mutants

/** 名前の代表（API モデルの Name: 0-64 文字、`(?!^[0-9]+$)([a-zA-Z0-9\-_' ']+)`）。 */
const NAME_SAMPLES = ['n', 'a b', 'a-b_c', 'a.b', 'a/b', 'a:b', 'é', '123', '1a', 'a'.repeat(64), 'a'.repeat(65), 'a'.repeat(128), ' ', ''];
const PRIORITIES = [0, 1, 99, 100, 101, 9899, 9900, 9901, 10000];
const RP_SAMPLES = ['{"priority": 100}', '{"priority": 101}', '{"priority": 9899}', '{"priority": 9900}', '{"priority": 99}', '{"priority": 9901}',
  '{"priority": 0}', '{"priority": -1}', '{"priority": "101"}', '{"priority": 101.5}', '{"Priority": 101}', '{"priority": 101, "x": 1}', '{}', '[]',
  '{"priority": null}', 'priority=101', '{"priority": 101', ''];
const ARN_SAMPLES = [
  `arn:aws:sns:${REGION}:${TEMPLATE_ACCOUNT}:cdkpf-probe`,
  `arn:aws:route53resolver:${REGION}:${TEMPLATE_ACCOUNT}:firewall-rule-group/rslvr-frg-0123456789abcdef`,
  `arn:aws:route53resolver:${REGION}:${TEMPLATE_ACCOUNT}:resolver-rule/rslvr-rr-0123456789abcdef0`,
  `arn:aws:route53resolver:${REGION}:${TEMPLATE_ACCOUNT}:resolver-query-log-config/rslvr-rqlc-0123456789abcdef`,
  `arn:aws:route53resolver:us-west-2:${TEMPLATE_ACCOUNT}:firewall-rule-group/rslvr-frg-0123456789abcdef`,
  'arn:aws:route53:::hostedzone/Z0123456789ABCDEFGHIJ',
  `arn:aws:ec2:${REGION}:${TEMPLATE_ACCOUNT}:vpc-endpoint/vpce-0123456789abcdef0`,
  'not-an-arn', '',
];
const RESOURCE_ID_SAMPLES = ['vpc-0123456789abcdef0', 'subnet-0123456789abcdef0', 'vpc-1', 'x', 'a'.repeat(65), ''];

function numberSamples(v: number, key: string): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, 1, ...(key === 'Priority' ? PRIORITIES : [])])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(kind: Kind, base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'number') for (const n of numberSamples(v, key)) yield ['number', setAt(base, at, n)];
    const strs = at.length === 1 && key === 'Name' ? NAME_SAMPLES
      : key === 'ResourceProperties' ? RP_SAMPLES
        : key === 'ResourceArn' ? ARN_SAMPLES
          : key === 'ResourceId' ? RESOURCE_ID_SAMPLES : undefined;
    if (strs) for (const e of strs) if (e !== v) yield ['format', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !strs) yield ['empty-string', setAt(base, at, '')];
  }
  // 参照で書かれた値も、代表の値に差し替える
  for (const k of ['Name', 'ResourceArn', 'ResourceId', 'ProfileId']) {
    if (!intrinsic(base[k])) continue;
    const strs = k === 'Name' ? NAME_SAMPLES : k === 'ResourceArn' ? ARN_SAMPLES : k === 'ResourceId' ? RESOURCE_ID_SAMPLES : ['rp-0123456789abcdef', 'x', ''];
    for (const e of strs) yield ['format', { ...clone(base), [k]: e }];
  }
  if (kind === 'rassoc' && base.ResourceProperties === undefined) for (const e of RP_SAMPLES) yield ['add', { ...clone(base), ResourceProperties: e }];
}

/** 項目を足す（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Record<Kind, [PathT, unknown[]][]>> = {
  profile: [[['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }], [{ Key: 'k', Value: '' }], [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }]]]],
  passoc: [[['Priority'], PRIORITIES], [['Tags'], [[{ Key: 'k', Value: 'v' }]]]],
  rassoc: [],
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
 * リソースを複製する（同じ Profile に同じリソース、同じ VPC に同じ Priority の 2 つ目、Profile の名前の重複）。
 * 複製の Name は CloudFormation の名前の作り方に合わせて別の値にし、`same` は Name まで同じにしたもの。
 */
function* gClones(template: any, id: string): Iterable<Mutant> {
  const r = template.Resources[id];
  const kind = KIND_OF[r.Type];
  const nid = `${id}Dup`;
  if (template.Resources[nid] !== undefined) return;
  const add = (props: P) => {
    const t = clone(template);
    t.Resources[nid] = { ...clone(r), Properties: props };
    return t;
  };
  const props = propsAt(template, id);
  const renamed = { ...clone(props), Name: typeof props.Name === 'string' ? `${props.Name}-dup` : { 'Fn::Join': ['-', [props.Name, 'dup']] } };
  yield ['clone-same', add(clone(props))];
  yield ['clone', add(renamed)];
  if (kind === 'passoc') {
    for (const pr of [100, 101, 9900]) yield ['clone', add({ ...clone(renamed), Priority: pr })];
  }
  if (kind === 'rassoc' && typeof props.ResourceProperties === 'string') {
    yield ['clone', add({ ...clone(renamed), ResourceProperties: '{"priority": 102}' })];
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const route53profiles: ApiFamily = {
  name: 'route53profiles',
  resourceTypes: PROFILE_TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-route53profiles-')).sort(),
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
      if (ft && ft.Type === pass.Resources[id].Type) for (const [k, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [k, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const [k, p] of gOmission(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gValues(kind, base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gDuplicates(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gAdds(kind, base)) yield [k, withProps(pass, id, p)];
      yield* gClones(pass, id);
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
