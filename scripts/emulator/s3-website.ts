/**
 * emulator-sweep の S3 ウェブサイト ファミリー（AWS::S3::Bucket の WebsiteConfiguration -> PutBucketWebsite）。
 *
 * マッパーは手書き。CloudFormation と S3 API は同じ構造を別の名前で書く:
 *   IndexDocument: "<suffix>"           -> IndexDocument: { Suffix }
 *   ErrorDocument: "<key>"              -> ErrorDocument: { Key }
 *   RedirectAllRequestsTo{HostName, Protocol}                       -> 同名
 *   RoutingRules[].RoutingRuleCondition{HttpErrorCodeReturnedEquals, KeyPrefixEquals} -> RoutingRules[].Condition
 *   RoutingRules[].RedirectRule{HostName, HttpRedirectCode, Protocol, ReplaceKeyPrefixWith, ReplaceKeyWith} -> RoutingRules[].Redirect
 * それ以外の項目は MapperError（黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。
 * 空のオブジェクト（RoutingRuleCondition: {}、RedirectRule: {}）と空のリスト（RoutingRules: []）も、そのまま
 * 空の要素として送る（SDK v3 は <Condition/>、<Redirect/>、<RoutingRules/> にシリアライズする。実測）。
 * テンプレートが書いていないものは足さない（RedirectRule が無いルールには Redirect を作らない）。
 *
 * CloudFormation のスキーマが文字列の HttpRedirectCode / HttpErrorCodeReturnedEquals に整数リテラルが
 * 書かれていれば、CloudFormation と同じく文字列にして送る。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-s3 は list-refresh テスト用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateBucketCommand,
  DeleteBucketCommand,
  GetBucketWebsiteCommand,
  PutBucketWebsiteCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- mapper

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

/** スキーマ上は文字列の HTTP コード。整数リテラルは CloudFormation と同じく文字列にする。 */
function code(v: unknown, where: string): string {
  if (typeof v === 'number' && Number.isInteger(v)) return String(v);
  return str(v, where);
}

const REDIRECT_FIELDS = ['HostName', 'HttpRedirectCode', 'Protocol', 'ReplaceKeyPrefixWith', 'ReplaceKeyWith'] as const;
const CONDITION_FIELDS = ['HttpErrorCodeReturnedEquals', 'KeyPrefixEquals'] as const;

function mapRedirect(r: unknown, where: string): Record<string, string> {
  if (!isObj(r)) throw new MapperError(`${where}: not an object`);
  only(r, REDIRECT_FIELDS, where);
  const out: Record<string, string> = {};
  for (const k of REDIRECT_FIELDS) {
    if (r[k] === undefined) continue;
    out[k] = k === 'HttpRedirectCode' ? code(r[k], `${where}.${k}`) : str(r[k], `${where}.${k}`);
  }
  return out;
}

function mapCondition(c: unknown, where: string): Record<string, string> {
  if (!isObj(c)) throw new MapperError(`${where}: not an object`);
  only(c, CONDITION_FIELDS, where);
  const out: Record<string, string> = {};
  if (c.HttpErrorCodeReturnedEquals !== undefined) out.HttpErrorCodeReturnedEquals = code(c.HttpErrorCodeReturnedEquals, `${where}.HttpErrorCodeReturnedEquals`);
  if (c.KeyPrefixEquals !== undefined) out.KeyPrefixEquals = str(c.KeyPrefixEquals, `${where}.KeyPrefixEquals`);
  return out;
}

export function mapRoutingRule(rule: unknown, where = 'RoutingRules[0]'): Record<string, unknown> {
  if (!isObj(rule)) throw new MapperError(`${where}: not an object`);
  only(rule, ['RedirectRule', 'RoutingRuleCondition'], where);
  const out: Record<string, unknown> = {};
  if (rule.RoutingRuleCondition !== undefined) out.Condition = mapCondition(rule.RoutingRuleCondition, `${where}.RoutingRuleCondition`);
  if (rule.RedirectRule !== undefined) out.Redirect = mapRedirect(rule.RedirectRule, `${where}.RedirectRule`);
  return out;
}

/** CloudFormation の WebsiteConfiguration -> PutBucketWebsite の WebsiteConfiguration。 */
export function mapWebsite(wc: unknown): Record<string, unknown> {
  if (!isObj(wc)) throw new MapperError('WebsiteConfiguration: not an object');
  only(wc, ['IndexDocument', 'ErrorDocument', 'RedirectAllRequestsTo', 'RoutingRules'], 'WebsiteConfiguration');
  const out: Record<string, unknown> = {};
  if (wc.IndexDocument !== undefined) out.IndexDocument = { Suffix: str(wc.IndexDocument, 'WebsiteConfiguration.IndexDocument') };
  if (wc.ErrorDocument !== undefined) out.ErrorDocument = { Key: str(wc.ErrorDocument, 'WebsiteConfiguration.ErrorDocument') };
  if (wc.RedirectAllRequestsTo !== undefined) {
    const w = 'WebsiteConfiguration.RedirectAllRequestsTo';
    const r = wc.RedirectAllRequestsTo;
    if (!isObj(r)) throw new MapperError(`${w}: not an object`);
    only(r, ['HostName', 'Protocol'], w);
    const ra: Record<string, string> = {};
    if (r.HostName !== undefined) ra.HostName = str(r.HostName, `${w}.HostName`);
    if (r.Protocol !== undefined) ra.Protocol = str(r.Protocol, `${w}.Protocol`);
    out.RedirectAllRequestsTo = ra;
  }
  if (wc.RoutingRules !== undefined) {
    if (!Array.isArray(wc.RoutingRules)) throw new MapperError('WebsiteConfiguration.RoutingRules: not a list');
    out.RoutingRules = wc.RoutingRules.map((r: unknown, i: number) => mapRoutingRule(r, `RoutingRules[${i}]`));
  }
  return out;
}

// ---------------------------------------------------------------- template helpers

/** WebsiteConfiguration を持つ最初のリソース。 */
export function websiteOf(template: any): { type: string; wc: any } {
  for (const res of Object.values<any>(template?.Resources ?? {})) {
    if (isObj(res?.Properties) && 'WebsiteConfiguration' in res.Properties) {
      const type = String(res.Type ?? '');
      if (type !== 'AWS::S3::Bucket') throw new MapperError(`WebsiteConfiguration on ${type}, expected AWS::S3::Bucket`);
      return { type, wc: res.Properties.WebsiteConfiguration };
    }
  }
  throw new MapperError('no resource with a WebsiteConfiguration');
}

export function withWebsite(template: any, wc: any): any {
  const t = clone(template);
  for (const res of Object.values<any>(t.Resources ?? {})) {
    if (isObj(res?.Properties) && 'WebsiteConfiguration' in res.Properties) res.Properties.WebsiteConfiguration = clone(wc);
  }
  return t;
}

/**
 * 往復比較用の正規化。S3 の GetBucketWebsite は空の RoutingRules を返さない（エミュレータで実測、
 * <RoutingRules/> を送っても Get には現れない）ので、送った空リストは比較からだけ外す。送る入力は変えない。
 */
export function roundTripView(apiInput: Record<string, unknown>): Record<string, unknown> {
  const v = clone(apiInput);
  if (Array.isArray(v.RoutingRules) && v.RoutingRules.length === 0) delete v.RoutingRules;
  return v;
}

// ---------------------------------------------------------------- mutants

type Wc = Record<string, any>;
type Gen = Iterable<readonly [string, Wc]>;

const HOST = 'example.com';
/** 4xx/5xx の両端、内側、外側（2xx/3xx/6xx）、非数値、空、整数リテラル。 */
const ERROR_CODES: (string | number)[] = ['400', '403', '404', '499', '500', '503', '599', '200', '301', '399', '600', '0', '4xx', 'abc', '', 404];
/** 3xx の両端（300 は除外される）、内側、外側。 */
const REDIRECT_CODES: (string | number)[] = ['300', '301', '302', '303', '304', '307', '308', '399', '200', '400', 'abc', '', 301];
const PROTOCOLS = ['http', 'https', 'HTTP', 'Https', 'ftp', ''];
const HOSTNAMES = ['', 'example.net', 'https://example.net', 'example.net:8080'];
const SUFFIXES = ['', ' ', 'index', 'index.html', 'a/index.html', '/index.html'];
const ERROR_KEYS = ['', 'error.html', 'errors/404.html'];

/** ReplaceKeyWith / ReplaceKeyPrefixWith の組（無し・片方・両方・空文字）。 */
const REPLACE_KEY_SETS: Record<string, string>[] = [
  {},
  { ReplaceKeyWith: 'a.html' },
  { ReplaceKeyPrefixWith: 'b/' },
  { ReplaceKeyWith: 'a.html', ReplaceKeyPrefixWith: 'b/' },
  { ReplaceKeyWith: '' },
  { ReplaceKeyPrefixWith: '' },
  { ReplaceKeyWith: '', ReplaceKeyPrefixWith: '' },
  { ReplaceKeyWith: 'a.html', ReplaceKeyPrefixWith: '' },
  { ReplaceKeyWith: '', ReplaceKeyPrefixWith: 'b/' },
];

const rules = (wc: Wc): any[] => (Array.isArray(wc.RoutingRules) ? wc.RoutingRules : []);

function* gOmission(base: Wc): Gen {
  for (const k of Object.keys(base)) { const w = clone(base); delete w[k]; yield ['omission', w]; }
  for (const [i, r] of rules(base).entries()) {
    for (const part of ['RoutingRuleCondition', 'RedirectRule']) {
      if (!isObj(r[part])) continue;
      { const w = clone(base); delete w.RoutingRules[i][part]; yield ['omission', w]; }
      for (const f of Object.keys(r[part])) { const w = clone(base); delete w.RoutingRules[i][part][f]; yield ['omission', w]; }
    }
  }
  if ('RedirectAllRequestsTo' in base && isObj(base.RedirectAllRequestsTo)) {
    for (const f of Object.keys(base.RedirectAllRequestsTo)) { const w = clone(base); delete w.RedirectAllRequestsTo[f]; yield ['omission', w]; }
  }
}

function* gEmpty(base: Wc): Gen {
  for (const [i, r] of rules(base).entries()) {
    for (const part of ['RoutingRuleCondition', 'RedirectRule']) {
      if (isObj(r[part]) && Object.keys(r[part]).length === 0) continue;
      const w = clone(base); w.RoutingRules[i][part] = {}; yield ['empty-object', w];
    }
  }
  if ('RoutingRules' in base && rules(base).length) { const w = clone(base); w.RoutingRules = []; yield ['empty-object', w]; }
  if ('RedirectAllRequestsTo' in base) { const w = clone(base); w.RedirectAllRequestsTo = {}; yield ['empty-object', w]; }
  yield ['empty-object', {}];
}

/** 既にある値を、その項目の値域の代表で置き換える。 */
function* gValues(base: Wc): Gen {
  if ('IndexDocument' in base) for (const s of SUFFIXES) { const w = clone(base); w.IndexDocument = s; yield ['document-value', w]; }
  if ('ErrorDocument' in base) for (const s of ERROR_KEYS) { const w = clone(base); w.ErrorDocument = s; yield ['document-value', w]; }
  if (isObj(base.RedirectAllRequestsTo)) {
    for (const p of PROTOCOLS) { const w = clone(base); w.RedirectAllRequestsTo.Protocol = p; yield ['protocol', w]; }
    for (const h of HOSTNAMES) { const w = clone(base); w.RedirectAllRequestsTo.HostName = h; yield ['hostname', w]; }
  }
  for (const [i, r] of rules(base).entries()) {
    if (isObj(r.RoutingRuleCondition)) {
      for (const c of ERROR_CODES) { const w = clone(base); w.RoutingRules[i].RoutingRuleCondition.HttpErrorCodeReturnedEquals = c; yield ['error-code', w]; }
      { const w = clone(base); w.RoutingRules[i].RoutingRuleCondition.KeyPrefixEquals = ''; yield ['condition-value', w]; }
    }
    if (isObj(r.RedirectRule)) {
      for (const p of PROTOCOLS) { const w = clone(base); w.RoutingRules[i].RedirectRule.Protocol = p; yield ['protocol', w]; }
      for (const c of REDIRECT_CODES) { const w = clone(base); w.RoutingRules[i].RedirectRule.HttpRedirectCode = c; yield ['redirect-code', w]; }
      for (const h of HOSTNAMES) { const w = clone(base); w.RoutingRules[i].RedirectRule.HostName = h; yield ['hostname', w]; }
    }
  }
}

/** 兄弟の足し引き: RedirectAllRequestsTo と他の設定の同居、ルールの複製、2 番目の位置の空条件。 */
function* gSiblings(base: Wc): Gen {
  if (!('RedirectAllRequestsTo' in base)) {
    const w = clone(base); w.RedirectAllRequestsTo = { HostName: 'example.net' }; yield ['redirect-all-sibling', w];
  } else {
    for (const extra of [{ IndexDocument: 'index.html' }, { ErrorDocument: 'error.html' }, { RoutingRules: [] },
      { RoutingRules: [{ RedirectRule: { HostName: HOST } }] }]) yield ['redirect-all-sibling', { ...clone(base), ...extra }];
  }
  if (!('IndexDocument' in base)) { const w = clone(base); w.IndexDocument = 'index.html'; yield ['index-added', w]; }
  if (!('ErrorDocument' in base)) { const w = clone(base); w.ErrorDocument = 'error.html'; yield ['error-added', w]; }
  const rs = rules(base);
  if (rs.length) {
    { const w = clone(base); w.RoutingRules.push(clone(rs[0])); yield ['duplication', w]; }
    { const w = clone(base); w.RoutingRules.push({ RoutingRuleCondition: {}, RedirectRule: { HostName: HOST } }); yield ['second-rule', w]; }
    { const w = clone(base); w.RoutingRules.push({ RoutingRuleCondition: { KeyPrefixEquals: 'x/' }, RedirectRule: {} }); yield ['second-rule', w]; }
    { const w = clone(base); w.RoutingRules.push({ RedirectRule: { ReplaceKeyWith: 'a', ReplaceKeyPrefixWith: 'b/' } }); yield ['second-rule', w]; }
  }
}

const GENERIC = [gOmission, gEmpty, gValues, gSiblings];

const W = 'pf-s3-website-';
const ruleWith = (cond: Record<string, unknown> | undefined, redirect: Record<string, unknown> | undefined): Record<string, unknown> => ({
  ...(cond === undefined ? {} : { RoutingRuleCondition: cond }),
  ...(redirect === undefined ? {} : { RedirectRule: redirect }),
});

function* specific(ruleId: string, pass: Wc): Gen {
  const withRule0 = (kind: string, r: Record<string, unknown>): readonly [string, Wc] => {
    const w = clone(pass); w.RoutingRules = [r]; return [kind, w];
  };
  if (ruleId === `${W}empty-condition`) {
    const conds: (Record<string, unknown> | undefined)[] = [undefined, {}, { KeyPrefixEquals: '' }, { KeyPrefixEquals: 'docs/' },
      { HttpErrorCodeReturnedEquals: '404' }, { KeyPrefixEquals: 'docs/', HttpErrorCodeReturnedEquals: '404' },
      { KeyPrefixEquals: '', HttpErrorCodeReturnedEquals: '' }];
    for (const c of conds) {
      for (const r of [{ HostName: HOST }, { ReplaceKeyWith: 'a.html' }, {}]) yield withRule0('condition-shape', ruleWith(c, r));
    }
    for (const c of ERROR_CODES) yield withRule0('error-code', ruleWith({ HttpErrorCodeReturnedEquals: c }, { HostName: HOST }));
    // 空の条件をリストの各位置に
    for (let n = 2; n <= 3; n++) {
      for (let at = 0; at < n; at++) {
        const w = clone(pass);
        w.RoutingRules = Array.from({ length: n }, (_, i) => ruleWith(i === at ? {} : { KeyPrefixEquals: `p${i}/` }, { HostName: HOST }));
        yield ['condition-position', w];
      }
    }
  }
  if (ruleId === `${W}replace-key-exclusive`) {
    for (const keys of REPLACE_KEY_SETS) {
      for (const extra of [{}, { HostName: HOST }, { Protocol: 'https', HttpRedirectCode: '301' }]) {
        for (const cond of [undefined, { KeyPrefixEquals: 'docs/' }, { HttpErrorCodeReturnedEquals: '404' }]) {
          yield withRule0('replace-key-set', ruleWith(cond, { ...keys, ...extra }));
        }
      }
    }
    for (const p of PROTOCOLS) yield withRule0('protocol', ruleWith(undefined, { Protocol: p }));
    for (const c of REDIRECT_CODES) yield withRule0('redirect-code', ruleWith(undefined, { HttpRedirectCode: c }));
    for (const h of HOSTNAMES) yield withRule0('hostname', ruleWith(undefined, { HostName: h }));
    // 両方指定をリストの 2 番目に
    const w = clone(pass);
    w.RoutingRules = [ruleWith(undefined, { ReplaceKeyWith: 'a.html' }), ruleWith({ KeyPrefixEquals: 'x/' }, { ReplaceKeyWith: 'a', ReplaceKeyPrefixWith: 'b/' })];
    yield ['replace-key-position', w];
  }
  if (ruleId === `${W}redirect-exclusive`) {
    const siblings: Record<string, unknown>[] = [
      {}, { IndexDocument: 'index.html' }, { ErrorDocument: 'error.html' }, { RoutingRules: [] },
      { RoutingRules: [ruleWith(undefined, { HostName: HOST })] }, { IndexDocument: 'index.html', ErrorDocument: 'error.html' },
      { IndexDocument: 'index.html', RoutingRules: [ruleWith({ KeyPrefixEquals: 'docs/' }, { HostName: HOST })] },
      { IndexDocument: '' }, { ErrorDocument: '' },
    ];
    for (const s of siblings) {
      for (const ra of [{ HostName: 'example.net' }, { HostName: 'example.net', Protocol: 'https' }]) {
        yield ['redirect-all-combo', { RedirectAllRequestsTo: ra, ...clone(s) }];
      }
    }
    for (const p of PROTOCOLS) yield ['protocol', { RedirectAllRequestsTo: { HostName: 'example.net', Protocol: p } }];
    for (const h of HOSTNAMES) yield ['hostname', { RedirectAllRequestsTo: { HostName: h } }];
    yield ['hostname', { RedirectAllRequestsTo: { Protocol: 'https' } }];
    yield ['hostname', { RedirectAllRequestsTo: {} }];
  }
  if (ruleId === `${W}routing-rules-need-index`) {
    const routing: (unknown[] | undefined)[] = [undefined, [], [ruleWith(undefined, { HostName: HOST })],
      [ruleWith({ KeyPrefixEquals: 'a/' }, { HostName: HOST }), ruleWith({ HttpErrorCodeReturnedEquals: '404' }, { ReplaceKeyWith: 'e.html' })]];
    for (const index of [undefined, ...SUFFIXES]) {
      for (const error of [undefined, 'error.html']) {
        for (const rr of routing) {
          const w: Wc = {};
          if (index !== undefined) w.IndexDocument = index;
          if (error !== undefined) w.ErrorDocument = error;
          if (rr !== undefined) w.RoutingRules = clone(rr);
          yield ['document-combo', w];
        }
      }
    }
    for (const e of ERROR_KEYS) yield ['document-value', { IndexDocument: 'index.html', ErrorDocument: e }];
    // ルール数の上限（50）の両側
    for (const n of [49, 50, 51]) {
      yield ['rule-count', {
        IndexDocument: 'index.html',
        RoutingRules: Array.from({ length: n }, (_, i) => ruleWith({ KeyPrefixEquals: `p${i}/` }, { HostName: HOST })),
      }];
    }
  }
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, S3Client>();
function s3(conn: EmulatorConnection): S3Client {
  let c = clients.get(conn);
  if (!c) {
    c = new S3Client({ ...clientConfig(conn), forcePathStyle: true });
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: Record<string, unknown>;
  try {
    input = mapWebsite(websiteOf(template).wc);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = s3(conn);
  const bucket = `pfw-${randomBytes(8).toString('hex')}`;
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  try {
    await client.send(new CreateBucketCommand({ Bucket: bucket }));
  } catch (e) {
    return fail('create_bucket', e);
  }
  try {
    try {
      await client.send(new PutBucketWebsiteCommand({ Bucket: bucket, WebsiteConfiguration: input as any }));
    } catch (e) {
      const se = serviceError(e);
      if (!se) return fail('put', e);
      if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
    }
    let got: any;
    try {
      got = await client.send(new GetBucketWebsiteCommand({ Bucket: bucket }));
    } catch (e) {
      return fail('get', e);
    }
    const { $metadata: _m, ...returned } = got;
    return { outcome: 'accepted', roundTripMismatches: subsetMismatches(canonicalJson(roundTripView(input)), canonicalJson(returned)) };
  } finally {
    await client.send(new DeleteBucketCommand({ Bucket: bucket })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const s3Website: ApiFamily = {
  name: 's3-website',
  resourceTypes: ['AWS::S3::Bucket'],
  selectRules: (ids) => ids.filter((id) => /^pf-s3-website-/.test(id)).sort(),
  // CloudFormation の WebsiteConfiguration で書けて PutBucketWebsite で書けない区別は、対象 5 ルールには無い:
  // 空の RoutingRuleCondition / RedirectRule / RoutingRules は空要素として送れる（<Condition/> など、実測）。
  // 対象ルールのうち API 直叩きで原理的に測れないものは無いので空。
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput: (template) => mapWebsite(websiteOf(template).wc),
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    const passWc = websiteOf(pass).wc;
    const failWc = websiteOf(fail).wc;
    yield ['base-pass', pass];
    yield ['base-fail', withWebsite(pass, failWc)];
    for (const g of GENERIC) for (const [kind, wc] of g(passWc)) yield [kind, withWebsite(pass, wc)];
    for (const [kind, wc] of specific(ruleId, passWc)) yield [kind, withWebsite(pass, wc)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const wc = websiteOf(template).wc;
    const v = (n: any) => withWebsite(template, n);
    if (!isObj(wc)) return;
    for (const k of Object.keys(wc)) { const n = clone(wc); delete n[k]; yield [`remove ${k}`, v(n)]; }
    const rs = rules(wc);
    if (rs.length > 1) {
      for (let i = 0; i < rs.length; i++) { const n = clone(wc); n.RoutingRules.splice(i, 1); yield [`remove RoutingRules[${i}]`, v(n)]; }
    }
    for (const [i, r] of rs.entries()) {
      if (!isObj(r)) continue;
      for (const part of ['RoutingRuleCondition', 'RedirectRule']) {
        if (!(part in r)) continue;
        { const n = clone(wc); delete n.RoutingRules[i][part]; yield [`remove RoutingRules[${i}].${part}`, v(n)]; }
        if (!isObj(r[part])) continue;
        for (const f of Object.keys(r[part])) { const n = clone(wc); delete n.RoutingRules[i][part][f]; yield [`remove RoutingRules[${i}].${part}.${f}`, v(n)]; }
      }
    }
    if (isObj(wc.RedirectAllRequestsTo)) {
      for (const f of Object.keys(wc.RedirectAllRequestsTo)) { const n = clone(wc); delete n.RedirectAllRequestsTo[f]; yield [`remove RedirectAllRequestsTo.${f}`, v(n)]; }
    }
  },
  focus: (template) => websiteOf(template).wc,
};
