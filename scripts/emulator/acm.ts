/**
 * emulator-sweep の AWS Certificate Manager ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを API で作る（論理 ID 順）:
 *   AWS::CertificateManager::Certificate -> RequestCertificate（DomainName / SubjectAlternativeNames / ValidationMethod /
 *                                           KeyAlgorithm / CertificateAuthorityArn / RootHierarchyType / CertificateUsage は
 *                                           同名、Tags はそのまま Key/Value のリスト、CertificateTransparencyLoggingPreference と
 *                                           CertificateExport は Options.{CertificateTransparencyLoggingPreference, Export}）
 *   AWS::CertificateManager::Account     -> PutAccountConfiguration（ExpiryEventsConfiguration -> ExpiryEvents、
 *                                           IdempotencyToken は呼び出しごとに作る）
 * 受理されたら DescribeCertificate / ListTagsForCertificate / GetAccountConfiguration で往復を確かめ、
 * DeleteCertificate で消す（アカウント設定は既定の 45 日に戻す。エミュレータの中だけの状態）。
 *
 * DomainValidationOptions はハンドラーが選んで送る（実機 2026-09-24 / 2026-11-26、pf-acm-domain-validation-option-known-domain の
 * 記録）: ValidationDomain だけのエントリは RequestCertificate の DomainValidationOptions に入り、HostedZoneId だけのエントリは
 * ハンドラーが検証レコードを書く先の指示で API には行かない（送らない）。両方あるエントリはハンドラー自身が拒否する
 * （"You can only have value for validationDomain or HostedZoneId but not both."）ので API の入力ではなく MapperError、
 * どちらも無いエントリは ValidationDomain の無いまま送られる（実機は "Value null at 'domainValidationOptions.1.member.validationDomain'"）。
 *
 * マッパーは手書き。知らない項目は MapperError（黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。
 * 値はリテラルだけを読む（組み込み関数は MapperError）。CertificateArn（読み取り専用）も MapperError。
 * テンプレートの自アカウント 123456789012 はエミュレータの 000000000000 に読み替える（CertificateAuthorityArn）。
 * Private CA はエミュレータに作らない: CertificateAuthorityArn は形だけの ARN として送る（エミュレータ 1.0.1111 は
 * 存在しない CA の ARN でも受理する。実測）。
 * DescribeCertificate は KeyAlgorithm を `EC-prime256v1` の形で、SubjectAlternativeNames を DomainName を先頭に足した形で
 * 返すので、比較の前にそろえる。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-acm は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  ACMClient, DeleteCertificateCommand, DescribeCertificateCommand, GetAccountConfigurationCommand, ListTagsForCertificateCommand,
  PutAccountConfigurationCommand, RequestCertificateCommand,
} from '@aws-sdk/client-acm';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const CERT_TYPE = 'AWS::CertificateManager::Certificate';
const ACCOUNT_TYPE = 'AWS::CertificateManager::Account';
const TYPES = [CERT_TYPE, ACCOUNT_TYPE];
export const EMULATOR_ACCOUNT = '000000000000';
const TEMPLATE_ACCOUNT = '123456789012';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- mapper helpers

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v.split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  if (isObj(v)) throw new MapperError(`${where}: intrinsic ${Object.keys(v)[0]} is not supported`);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

function list(v: unknown, where: string): unknown[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v;
}

function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer: ${JSON.stringify(v)}`);
}

// ---------------------------------------------------------------- mapper

export type AcmCall =
  | { readonly kind: 'certificate'; readonly id: string; readonly input: Record<string, any> }
  | { readonly kind: 'account'; readonly id: string; readonly input: Record<string, any> };

const CERT_FIELDS = ['DomainName', 'SubjectAlternativeNames', 'ValidationMethod', 'KeyAlgorithm', 'CertificateAuthorityArn', 'Tags',
  'DomainValidationOptions', 'CertificateTransparencyLoggingPreference', 'CertificateExport', 'RootHierarchyType', 'CertificateUsage'] as const;

/** CloudFormation の DomainValidationOptions -> RequestCertificate に行くエントリだけ（ヘッダーの説明どおり）。 */
export function mapDvos(v: unknown, where: string): Record<string, string>[] {
  const out: Record<string, string>[] = [];
  list(v, where).forEach((e, i) => {
    const w = `${where}[${i}]`;
    const o = obj(e, w);
    only(o, ['DomainName', 'ValidationDomain', 'HostedZoneId'], w);
    const hasVd = o.ValidationDomain !== undefined;
    const hasHz = o.HostedZoneId !== undefined;
    if (hasVd && hasHz) throw new MapperError(`${w}: ValidationDomain with HostedZoneId is refused by the CloudFormation handler itself, not by the API`);
    if (hasHz) return;
    const r: Record<string, string> = {};
    if (o.DomainName !== undefined) r.DomainName = str(o.DomainName, `${w}.DomainName`);
    if (hasVd) r.ValidationDomain = str(o.ValidationDomain, `${w}.ValidationDomain`);
    out.push(r);
  });
  return out;
}

export function mapCertificate(p: Record<string, any>, where: string): Record<string, any> {
  only(p, CERT_FIELDS, where);
  const out: Record<string, any> = {};
  for (const k of ['DomainName', 'ValidationMethod', 'KeyAlgorithm', 'CertificateAuthorityArn', 'RootHierarchyType', 'CertificateUsage'] as const) {
    if (p[k] !== undefined) out[k] = str(p[k], `${where}.${k}`);
  }
  if (p.SubjectAlternativeNames !== undefined) {
    out.SubjectAlternativeNames = list(p.SubjectAlternativeNames, `${where}.SubjectAlternativeNames`).map((x, i) => str(x, `${where}.SubjectAlternativeNames[${i}]`));
  }
  if (p.DomainValidationOptions !== undefined) {
    const d = mapDvos(p.DomainValidationOptions, `${where}.DomainValidationOptions`);
    if (d.length) out.DomainValidationOptions = d;
  }
  const options: Record<string, string> = {};
  if (p.CertificateTransparencyLoggingPreference !== undefined) options.CertificateTransparencyLoggingPreference = str(p.CertificateTransparencyLoggingPreference, `${where}.CertificateTransparencyLoggingPreference`);
  if (p.CertificateExport !== undefined) options.Export = str(p.CertificateExport, `${where}.CertificateExport`);
  if (Object.keys(options).length) out.Options = options;
  if (p.Tags !== undefined) {
    out.Tags = list(p.Tags, `${where}.Tags`).map((t, i) => {
      const w = `${where}.Tags[${i}]`;
      const o = obj(t, w);
      only(o, ['Key', 'Value'], w);
      const r: Record<string, string> = {};
      if (o.Key !== undefined) r.Key = str(o.Key, `${w}.Key`);
      if (o.Value !== undefined) r.Value = str(o.Value, `${w}.Value`);
      return r;
    });
  }
  return out;
}

export function mapAccount(p: Record<string, any>, where: string): Record<string, any> {
  only(p, ['ExpiryEventsConfiguration'], where);
  const out: Record<string, any> = {};
  if (p.ExpiryEventsConfiguration !== undefined) {
    const w = `${where}.ExpiryEventsConfiguration`;
    const e = obj(p.ExpiryEventsConfiguration, w);
    only(e, ['DaysBeforeExpiry'], w);
    out.ExpiryEvents = e.DaysBeforeExpiry === undefined ? {} : { DaysBeforeExpiry: int(e.DaysBeforeExpiry, `${w}.DaysBeforeExpiry`) };
  }
  return out;
}

export function targetsOf(template: any): string[] {
  const rs: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const others = Object.keys(rs).filter((k) => !TYPES.includes(rs[k]?.Type));
  if (others.length) throw new MapperError(`resources the family does not map: ${others.map((k) => `${k} (${rs[k]?.Type})`).join(', ')}`);
  const ids = Object.keys(rs).sort();
  if (!ids.length) throw new MapperError('no ACM resource in the template');
  return ids;
}

export function toApiInput(template: any): AcmCall[] {
  const rs: Record<string, any> = template.Resources;
  return targetsOf(template).map((id): AcmCall => {
    const res = rs[id];
    only(res, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy', 'Metadata'], id);
    const where = `${id}.Properties`;
    const props = res.Properties === undefined ? {} : obj(res.Properties, where);
    return res.Type === CERT_TYPE
      ? { kind: 'certificate', id, input: mapCertificate(props, where) }
      : { kind: 'account', id, input: mapAccount(props, where) };
  });
}

// ---------------------------------------------------------------- round trip

/** 往復比較用の形（送った入力側）。SAN は DomainName を足した集合、DVO は (ドメイン, 検証ドメイン) の集合、Tags は集合。 */
export function roundTripView(input: Record<string, any>): Record<string, any> {
  const v: Record<string, any> = {};
  if (input.DomainName !== undefined) v.DomainName = input.DomainName;
  if (input.KeyAlgorithm !== undefined) v.KeyAlgorithm = String(input.KeyAlgorithm).replace('_', '-');
  if (input.SubjectAlternativeNames !== undefined) v.SubjectAlternativeNames = [...new Set([input.DomainName, ...input.SubjectAlternativeNames])].sort();
  if (input.Options !== undefined) v.Options = clone(input.Options);
  if (input.DomainValidationOptions !== undefined) {
    v.DomainValidationOptions = [...new Set((input.DomainValidationOptions as any[]).map((d) => `${d.DomainName ?? input.DomainName}|${d.ValidationDomain}`))].sort();
  }
  if (input.Tags !== undefined) v.Tags = [...new Set((input.Tags as any[]).map((t) => `${t.Key}=${t.Value ?? ''}`))].sort();
  return v;
}

function describedView(c: Record<string, any>, tags: any[], input: Record<string, any>): Record<string, any> {
  const v: Record<string, any> = {
    DomainName: c.DomainName,
    KeyAlgorithm: c.KeyAlgorithm,
    SubjectAlternativeNames: [...new Set<string>(c.SubjectAlternativeNames ?? [])].sort(),
    Options: c.Options,
    Tags: [...new Set(tags.map((t) => `${t.Key}=${t.Value ?? ''}`))].sort(),
  };
  // DVO は送ったドメインだけを見る（ほかの SAN の既定の検証ドメインは比べない）
  const sent = new Set((input.DomainValidationOptions ?? []).map((d: any) => d.DomainName ?? input.DomainName));
  v.DomainValidationOptions = [...new Set((c.DomainValidationOptions ?? []).filter((d: any) => sent.has(d.DomainName)).map((d: any) => `${d.DomainName}|${d.ValidationDomain}`))].sort();
  return v;
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, ACMClient>();
function acm(conn: EmulatorConnection): ACMClient {
  let c = clients.get(conn);
  if (!c) {
    c = new ACMClient(clientConfig(conn));
    localOnly(c as any, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

const token = () => randomBytes(8).toString('hex');

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let calls: AcmCall[];
  try {
    calls = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = acm(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  try {
    for (const x of calls) {
      try {
        if (x.kind === 'certificate') {
          const arn = (await c.send(new RequestCertificateCommand({ ...x.input, IdempotencyToken: token() } as any))).CertificateArn;
          cleanup.push(() => c.send(new DeleteCertificateCommand({ CertificateArn: arn })));
          try {
            const d = await c.send(new DescribeCertificateCommand({ CertificateArn: arn }));
            const tg = await c.send(new ListTagsForCertificateCommand({ CertificateArn: arn }));
            mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.input)), canonicalJson(describedView(d.Certificate ?? {}, tg.Tags ?? [], x.input)), `${x.id}.`));
          } catch (e) {
            return fail(`get:${x.id}`, e);
          }
        } else {
          await c.send(new PutAccountConfigurationCommand({ ...x.input, IdempotencyToken: token() } as any));
          cleanup.push(() => c.send(new PutAccountConfigurationCommand({ ExpiryEvents: { DaysBeforeExpiry: 45 }, IdempotencyToken: token() })));
          try {
            const g = await c.send(new GetAccountConfigurationCommand({}));
            const sent = x.input.ExpiryEvents?.DaysBeforeExpiry;
            if (sent !== undefined && g.ExpiryEvents?.DaysBeforeExpiry !== sent) {
              mismatches.push(`${x.id}.ExpiryEvents.DaysBeforeExpiry: submitted ${sent} != returned ${g.ExpiryEvents?.DaysBeforeExpiry}`);
            }
          } catch (e) {
            return fail(`get:${x.id}`, e);
          }
        }
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`create:${x.id}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${x.id}: ${se.message}` };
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

function* nodes(v: unknown, at: (string | number)[] = []): Iterable<(string | number)[]> {
  if (Array.isArray(v)) {
    for (const [i, x] of v.entries()) { yield [...at, i]; yield* nodes(x, [...at, i]); }
    return;
  }
  if (!isObj(v)) return;
  for (const [k, x] of Object.entries(v)) { yield [...at, k]; yield* nodes(x, [...at, k]); }
}

function deleteAt(props: Record<string, any>, at: (string | number)[]): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) o = o[k];
  const last = at[at.length - 1];
  if (Array.isArray(o) && typeof last === 'number') o.splice(last, 1); else delete o[last];
  return n;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const label = (n: number) => 'a'.repeat(n);
/** n 文字ちょうどの FQDN（`.example.com` の手前をラベル 63 文字以内で埋める）。 */
export function fqdn(n: number, suffix = '.example.com'): string {
  const m = n - suffix.length;
  const chars: string[] = Array.from({ length: m }, (_, i) => ((i + 1) % 64 === 0 ? '.' : 'a'));
  if (chars[m - 1] === '.') { chars[m - 1] = 'b'; chars[m - 2] = '.'; }
  return `${chars.join('')}${suffix}`;
}

export const DOMAIN_NAMES: unknown[] = [
  'example.com', 'a.example.com', '*.example.com', '*.*.example.com', 'a.*.example.com', '*example.com', 'example', 'com', 'a', '',
  'EXAMPLE.com', 'example.com.', '.example.com', 'ex ample.com', 'ex_ample.com', 'ex@ample.com', '-ex.example.com', 'ex-.example.com',
  'xn--bcher-kva.example.com', 'bücher.example.com', '192.0.2.1', `${label(63)}.example.com`, `${label(64)}.example.com`,
  fqdn(63), fqdn(64), fqdn(65), fqdn(253), fqdn(254), 'example.local', 'example.internal', 'a..example.com',
];
export const VALIDATION_METHODS: unknown[] = ['DNS', 'EMAIL', 'HTTP', 'dns', 'Email', 'NONE', ''];
export const KEY_ALGORITHMS: unknown[] = ['RSA_1024', 'RSA_2048', 'RSA_3072', 'RSA_4096', 'EC_prime256v1', 'EC_secp384r1', 'EC_secp521r1', 'RSA-2048', 'rsa_2048', 'EC_P256', ''];
export const ON_OFF: unknown[] = ['ENABLED', 'DISABLED', 'enabled', 'ON', ''];
export const ROOTS: unknown[] = ['N2_AMAZON_MANAGED', 'N2_SFG2_AMAZON_MANAGED', 'n2_amazon_managed', 'PUBLIC', ''];
export const USAGES: unknown[] = ['CLIENT_AND_SERVER_AUTH', 'CLIENT_AUTH_ONLY', 'SERVER_AUTH_ONLY', ''];
const CA = 'arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/11111111-1111-1111-1111-111111111111';
export const CA_ARNS: unknown[] = [CA, 'arn:aws:acm-pca:us-west-2:123456789012:certificate-authority/11111111-1111-1111-1111-111111111111',
  'arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/11111111-1111-1111-1111-111111111111', 'not-an-arn', '',
  'arn:aws:acm:us-east-1:123456789012:certificate/11111111-1111-1111-1111-111111111111'];

const sans = (n: number, at = 'example.com') => Array.from({ length: n }, (_, i) => `s${i}.${at}`);
export const SAN_LISTS: unknown[] = [
  [], ['example.com'], ['*.example.com'], ['*.*.example.com'], [''], ['a'], [fqdn(64)], [fqdn(65)], [fqdn(253)], [fqdn(254)],
  ['s.example.com', 's.example.com'], ['S.example.com', 's.example.com'], ['ex ample.com'], ['example.com.'],
  sans(9), sans(10), sans(11), sans(99), sans(100), sans(101),
];

export const TAG_LISTS: unknown[] = [
  [], [{ Key: 'k', Value: 'v' }], [{ Key: 'k', Value: '' }], [{ Key: '', Value: 'v' }], [{ Key: 'aws:x', Value: 'v' }], [{ Key: 'AWS:x', Value: 'v' }],
  [{ Key: label(127), Value: 'v' }], [{ Key: label(128), Value: 'v' }], [{ Key: label(129), Value: 'v' }],
  [{ Key: 'k', Value: label(256) }], [{ Key: 'k', Value: label(257) }], [{ Key: 'k*', Value: 'v' }], [{ Key: 'k', Value: 'v*' }],
  [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }], [{ Key: 'k' }],
  Array.from({ length: 50 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })), Array.from({ length: 51 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })),
];

/** fail から pass への差分を 1 か所ずつ持ち込む（最上位のプロパティ単位）。 */
function* gFromFail(pass: Props, fail: Props): Gen {
  for (const k of new Set([...Object.keys(pass), ...Object.keys(fail)])) {
    if (JSON.stringify(pass[k]) === JSON.stringify(fail[k])) continue;
    const n = clone(pass);
    if (fail[k] === undefined) delete n[k]; else n[k] = clone(fail[k]);
    yield ['from-fail', n];
  }
}

function* gOmission(base: Props): Gen {
  for (const at of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: Props): Gen {
  const set = (k: string, v: unknown): Props => { const n = clone(base); n[k] = clone(v); return n; };
  for (const v of DOMAIN_NAMES) yield ['domain-name', set('DomainName', v)];
  for (const v of VALIDATION_METHODS) yield ['validation-method', set('ValidationMethod', v)];
  for (const v of KEY_ALGORITHMS) yield ['key-algorithm', set('KeyAlgorithm', v)];
  for (const v of ON_OFF) yield ['ct-logging', set('CertificateTransparencyLoggingPreference', v)];
  for (const v of ON_OFF) yield ['export', set('CertificateExport', v)];
  for (const v of SAN_LISTS) yield ['sans', set('SubjectAlternativeNames', v)];
  for (const v of TAG_LISTS) yield ['tags', set('Tags', v)];
  for (const v of CA_ARNS) yield ['ca-arn', set('CertificateAuthorityArn', v)];
  for (const v of ROOTS) yield ['root-hierarchy', set('RootHierarchyType', v)];
  for (const v of USAGES) yield ['certificate-usage', set('CertificateUsage', v)];
}

/** 項目どうしの組み合わせ（N2、Private CA、エクスポート、ワイルドカードと検証方法）。 */
function* gCombos(base: Props): Gen {
  const dn = typeof base.DomainName === 'string' ? base.DomainName : 'pf-acm.example.com';
  const keep = { DomainName: dn };
  for (const root of [undefined, 'N2_AMAZON_MANAGED', 'N2_SFG2_AMAZON_MANAGED']) {
    for (const usage of [undefined, 'CLIENT_AND_SERVER_AUTH', 'CLIENT_AUTH_ONLY']) {
      for (const vm of [undefined, 'DNS', 'EMAIL', 'HTTP']) {
        const p: Props = { ...keep };
        if (root) p.RootHierarchyType = root;
        if (usage) p.CertificateUsage = usage;
        if (vm) p.ValidationMethod = vm;
        yield ['n2-combo', p];
      }
    }
    if (root) {
      yield ['n2-combo', { ...keep, ValidationMethod: 'DNS', RootHierarchyType: root, CertificateAuthorityArn: CA }];
      yield ['n2-combo', { ...keep, ValidationMethod: 'DNS', RootHierarchyType: root, CertificateExport: 'ENABLED' }];
      yield ['n2-combo', { ...keep, ValidationMethod: 'DNS', RootHierarchyType: root, KeyAlgorithm: 'RSA_4096' }];
      yield ['n2-combo', { ...keep, ValidationMethod: 'DNS', RootHierarchyType: root, CertificateTransparencyLoggingPreference: 'ENABLED' }];
      yield ['n2-combo', { ...keep, ValidationMethod: 'DNS', RootHierarchyType: root, SubjectAlternativeNames: ['*.example.com'] }];
    }
  }
  for (const vm of [undefined, 'DNS', 'EMAIL', 'HTTP']) {
    const p: Props = { ...keep, CertificateAuthorityArn: CA };
    if (vm) p.ValidationMethod = vm;
    yield ['private-ca-combo', p];
    for (const k of ['RSA_4096', 'EC_secp521r1']) yield ['private-ca-combo', { ...p, KeyAlgorithm: k }];
    yield ['private-ca-combo', { ...p, CertificateExport: 'ENABLED' }];
    yield ['private-ca-combo', { ...p, CertificateTransparencyLoggingPreference: 'DISABLED' }];
    yield ['private-ca-combo', { ...p, DomainValidationOptions: [{ DomainName: dn, ValidationDomain: dn }] }];
  }
  for (const vm of [undefined, 'DNS', 'EMAIL', 'HTTP']) {
    for (const d of ['*.example.com', 'example.com']) {
      const p: Props = { DomainName: d };
      if (vm) p.ValidationMethod = vm;
      yield ['wildcard-method', p];
      yield ['wildcard-method', { ...p, SubjectAlternativeNames: ['*.example.com'] }];
    }
    for (const exp of ['ENABLED', 'DISABLED']) {
      const p: Props = { ...keep, CertificateExport: exp };
      if (vm) p.ValidationMethod = vm;
      yield ['export-combo', p];
      yield ['export-combo', { ...p, KeyAlgorithm: 'EC_secp384r1' }];
      yield ['export-combo', { ...p, CertificateTransparencyLoggingPreference: 'DISABLED' }];
    }
  }
}

/** DomainValidationOptions の形（ValidationDomain の上位/同一/無関係、HostedZoneId、両方、どちらも無し、重複、件数）。 */
function* gDvos(base: Props): Gen {
  const dn = typeof base.DomainName === 'string' ? base.DomainName : 'pf-acm.example.com';
  const parent = dn.includes('.') ? dn.slice(dn.indexOf('.') + 1) : dn;
  const vds = [dn, parent, 'example.com', 'com', 'other.example.org', `x.${dn}`, '', dn.toUpperCase(), `${dn}.`];
  for (const vm of ['EMAIL', 'DNS', undefined]) {
    for (const vd of vds) {
      const p: Props = { ...clone(base), DomainValidationOptions: [{ DomainName: dn, ValidationDomain: vd }] };
      if (vm) p.ValidationMethod = vm; else delete p.ValidationMethod;
      yield ['dvo-validation-domain', p];
    }
  }
  const set = (d: unknown): Props => ({ ...clone(base), DomainValidationOptions: clone(d) });
  yield ['dvo-shape', set([])];
  yield ['dvo-shape', set([{ DomainName: dn }])];
  yield ['dvo-shape', set([{ ValidationDomain: parent }])];
  yield ['dvo-shape', set([{ DomainName: dn, ValidationDomain: parent }, { DomainName: dn, ValidationDomain: parent }])];
  yield ['dvo-shape', set([{ DomainName: dn, ValidationDomain: parent }, { DomainName: dn, ValidationDomain: dn }])];
  yield ['dvo-shape', set([{ DomainName: `nope.${parent}`, ValidationDomain: parent }])];
  yield ['dvo-shape', set([{ DomainName: dn.toUpperCase(), ValidationDomain: parent }])];
  yield ['dvo-shape', set([{ DomainName: '', ValidationDomain: parent }])];
  yield ['dvo-shape', set([{ DomainName: `*.${parent}`, ValidationDomain: parent }])];
  yield ['dvo-shape', set([{ DomainName: dn, ValidationDomain: parent }, { DomainName: `nope.${parent}`, HostedZoneId: 'Z00000000000000000000' }])];
  for (const s of ['*.example.com', `alt.${dn}`]) {
    yield ['dvo-san', { ...clone(base), SubjectAlternativeNames: [s], DomainValidationOptions: [{ DomainName: s, ValidationDomain: 'example.com' }] }];
    yield ['dvo-san', { ...clone(base), SubjectAlternativeNames: [s], DomainValidationOptions: [{ DomainName: s, ValidationDomain: s.replace('*.', '') }] }];
  }
  const many = sans(10);
  yield ['dvo-count', { ...clone(base), SubjectAlternativeNames: many, DomainValidationOptions: many.map((s) => ({ DomainName: s, ValidationDomain: 'example.com' })) }];
  yield ['dvo-count', { ...clone(base), SubjectAlternativeNames: many, DomainValidationOptions: [dn, ...many].map((s) => ({ DomainName: s, ValidationDomain: 'example.com' })) }];
}

/** 2 つ目の証明書と、アカウント設定のリソース。 */
function* gSecond(t: any, id: string): Iterable<Mutant> {
  const n = clone(t);
  n.Resources[`${id}Twin`] = clone(t.Resources[id]);
  yield ['second-same', n];
  for (const days of [undefined, 1, 30, 45, 0, 46, -1, '30']) {
    const m = clone(t);
    m.Resources.AcmAccount = { Type: ACCOUNT_TYPE, Properties: { ExpiryEventsConfiguration: days === undefined ? {} : { DaysBeforeExpiry: days } } };
    yield ['account', m];
  }
}

// ---------------------------------------------------------------- known gaps

export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const certIds = (t: any): string[] => Object.keys(t?.Resources ?? {}).filter((x) => t.Resources[x]?.Type === CERT_TYPE).sort();

export const acmFamily: ApiFamily = {
  name: 'acm',
  resourceTypes: TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-acm-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = certIds(pass);
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (ft && ft.Type === CERT_TYPE) for (const [k, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [k, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gValues, gCombos, gDvos]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      yield* gSecond(pass, id);
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    let ids: string[];
    try { ids = targetsOf(template); } catch { return; }
    for (const id of ids) {
      if (ids.length > 1) { const n = clone(template); delete n.Resources[id]; yield [`remove ${id}`, n]; }
      const props = propsAt(template, id);
      for (const at of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => TYPES.includes(rs[x]?.Type)).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
