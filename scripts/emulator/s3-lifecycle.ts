/**
 * emulator-sweep の S3 ライフサイクル ファミリー（AWS::S3::Bucket / AWS::S3Express::DirectoryBucket の
 * LifecycleConfiguration -> PutBucketLifecycleConfiguration）。
 *
 * マッパーは手書き。CloudFormation の名前と流儀（単数 Transition、ExpirationInDays、文字列のサイズ、
 * ルール直下の Prefix / TagFilters）を S3 API の Filter と各アクションの構造に写す。fixture と変異体に
 * 出てくる項目だけを扱い、それ以外は MapperError で落とす（黙って捨てると、送っていない入力を
 * エミュレータが「受理した」ことになる）。SDK v3 は知らないメンバーを黙ってシリアライズから外すので、
 * 厳密さはここで持つしかない。
 *
 * 試作（Python）からの修正: Prefix と TagFilters 1 個の組み合わせは Filter.And{Prefix, Tags:[...]}。
 * And の中に単数の Tag は無い（試作は And{Tag} を作り、boto3 が送信前に拒否して判定不能になっていた）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-s3 は list-refresh テスト用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateBucketCommand,
  DeleteBucketCommand,
  GetBucketLifecycleConfigurationCommand,
  PutBucketLifecycleConfigurationCommand,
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

function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean literal: ${JSON.stringify(v)}`);
}

function date(v: unknown, where: string): Date {
  const d = new Date(str(v, where));
  if (Number.isNaN(d.getTime())) throw new MapperError(`${where}: not an ISO 8601 date: ${JSON.stringify(v)}`);
  return d;
}

function transition(t: unknown, where: string): Record<string, unknown> {
  if (!isObj(t)) throw new MapperError(`${where}: not an object`);
  only(t, ['StorageClass', 'TransitionInDays', 'TransitionDate'], where);
  const out: Record<string, unknown> = { StorageClass: str(t.StorageClass, `${where}.StorageClass`) };
  if (t.TransitionInDays !== undefined) out.Days = int(t.TransitionInDays, `${where}.TransitionInDays`);
  if (t.TransitionDate !== undefined) out.Date = date(t.TransitionDate, `${where}.TransitionDate`);
  if (out.Days === undefined && out.Date === undefined) throw new MapperError(`${where}: transition without TransitionInDays/TransitionDate`);
  return out;
}

function noncurrentTransition(t: unknown, where: string): Record<string, unknown> {
  if (!isObj(t)) throw new MapperError(`${where}: not an object`);
  only(t, ['StorageClass', 'TransitionInDays', 'NewerNoncurrentVersions'], where);
  const out: Record<string, unknown> = {
    StorageClass: str(t.StorageClass, `${where}.StorageClass`),
    NoncurrentDays: int(t.TransitionInDays, `${where}.TransitionInDays`),
  };
  if (t.NewerNoncurrentVersions !== undefined) out.NewerNoncurrentVersions = int(t.NewerNoncurrentVersions, `${where}.NewerNoncurrentVersions`);
  return out;
}

function filter(rule: Record<string, any>, where: string): Record<string, unknown> {
  const parts: [string, unknown][] = [];
  if (rule.Prefix !== undefined) parts.push(['Prefix', str(rule.Prefix, `${where}.Prefix`)]);
  const tagFilters = rule.TagFilters ?? [];
  if (!Array.isArray(tagFilters)) throw new MapperError(`${where}.TagFilters: not a list`);
  const tags = tagFilters.map((t: unknown, i: number) => {
    const w = `${where}.TagFilters[${i}]`;
    if (!isObj(t)) throw new MapperError(`${w}: not an object`);
    only(t, ['Key', 'Value'], w);
    return { Key: str(t.Key, `${w}.Key`), Value: str(t.Value, `${w}.Value`) };
  });
  if (tags.length) parts.push(['Tags', tags]);
  if (rule.ObjectSizeGreaterThan !== undefined) parts.push(['ObjectSizeGreaterThan', int(rule.ObjectSizeGreaterThan, `${where}.ObjectSizeGreaterThan`)]);
  if (rule.ObjectSizeLessThan !== undefined) parts.push(['ObjectSizeLessThan', int(rule.ObjectSizeLessThan, `${where}.ObjectSizeLessThan`)]);
  if (parts.length === 0) return { Prefix: '' };
  if (parts.length === 1) {
    const [k, v] = parts[0];
    // タグだけの Filter: 1 個なら Filter.Tag、2 個以上なら And{Tags}（Filter 直下に Tags は無い）
    if (k === 'Tags') return tags.length === 1 ? { Tag: tags[0] } : { And: { Tags: tags } };
    return { [k]: v };
  }
  // And の中のタグは個数によらず Tags（リスト）。And に単数の Tag は無い。
  return { And: Object.fromEntries(parts) };
}

const RULE_FIELDS = [
  'Id', 'Status', 'Prefix', 'TagFilters', 'ObjectSizeGreaterThan', 'ObjectSizeLessThan',
  'ExpirationInDays', 'ExpirationDate', 'ExpiredObjectDeleteMarker', 'Transition', 'Transitions',
  'NoncurrentVersionExpirationInDays', 'NoncurrentVersionExpiration', 'NoncurrentVersionTransition',
  'NoncurrentVersionTransitions', 'AbortIncompleteMultipartUpload',
] as const;

export function mapRule(rule: unknown, where = 'Rules[0]'): Record<string, unknown> {
  if (!isObj(rule)) throw new MapperError(`${where}: not an object`);
  only(rule, RULE_FIELDS, where);
  const out: Record<string, unknown> = { Status: rule.Status === undefined ? 'Enabled' : str(rule.Status, `${where}.Status`) };
  if (rule.Id !== undefined) out.ID = str(rule.Id, `${where}.Id`);
  out.Filter = filter(rule, where);

  const expiration: Record<string, unknown> = {};
  if (rule.ExpirationInDays !== undefined) expiration.Days = int(rule.ExpirationInDays, `${where}.ExpirationInDays`);
  if (rule.ExpirationDate !== undefined) expiration.Date = date(rule.ExpirationDate, `${where}.ExpirationDate`);
  if (rule.ExpiredObjectDeleteMarker !== undefined) {
    expiration.ExpiredObjectDeleteMarker = bool(rule.ExpiredObjectDeleteMarker, `${where}.ExpiredObjectDeleteMarker`);
  }
  if (Object.keys(expiration).length) out.Expiration = expiration;

  // CloudFormation の単数 Transition は API のリストに合流する（区別は API の入力モデルに無い = 変換ロス）
  const transitions: Record<string, unknown>[] = [];
  if (rule.Transition !== undefined) transitions.push(transition(rule.Transition, `${where}.Transition`));
  const plural = rule.Transitions ?? [];
  if (!Array.isArray(plural)) throw new MapperError(`${where}.Transitions: not a list`);
  plural.forEach((t: unknown, i: number) => transitions.push(transition(t, `${where}.Transitions[${i}]`)));
  if (transitions.length) out.Transitions = transitions;

  const nve: Record<string, unknown> = {};
  if (rule.NoncurrentVersionExpirationInDays !== undefined) {
    nve.NoncurrentDays = int(rule.NoncurrentVersionExpirationInDays, `${where}.NoncurrentVersionExpirationInDays`);
  }
  if (rule.NoncurrentVersionExpiration !== undefined) {
    const w = `${where}.NoncurrentVersionExpiration`;
    const e = rule.NoncurrentVersionExpiration;
    if (!isObj(e)) throw new MapperError(`${w}: not an object`);
    only(e, ['NoncurrentDays', 'NewerNoncurrentVersions'], w);
    if (nve.NoncurrentDays !== undefined) throw new MapperError(`${where}: both NoncurrentVersionExpirationInDays and NoncurrentVersionExpiration`);
    nve.NoncurrentDays = int(e.NoncurrentDays, `${w}.NoncurrentDays`);
    if (e.NewerNoncurrentVersions !== undefined) nve.NewerNoncurrentVersions = int(e.NewerNoncurrentVersions, `${w}.NewerNoncurrentVersions`);
  }
  if (Object.keys(nve).length) out.NoncurrentVersionExpiration = nve;

  const nvt: Record<string, unknown>[] = [];
  if (rule.NoncurrentVersionTransition !== undefined) nvt.push(noncurrentTransition(rule.NoncurrentVersionTransition, `${where}.NoncurrentVersionTransition`));
  const nvts = rule.NoncurrentVersionTransitions ?? [];
  if (!Array.isArray(nvts)) throw new MapperError(`${where}.NoncurrentVersionTransitions: not a list`);
  nvts.forEach((t: unknown, i: number) => nvt.push(noncurrentTransition(t, `${where}.NoncurrentVersionTransitions[${i}]`)));
  if (nvt.length) out.NoncurrentVersionTransitions = nvt;

  if (rule.AbortIncompleteMultipartUpload !== undefined) {
    const w = `${where}.AbortIncompleteMultipartUpload`;
    const a = rule.AbortIncompleteMultipartUpload;
    if (!isObj(a)) throw new MapperError(`${w}: not an object`);
    only(a, ['DaysAfterInitiation'], w);
    out.AbortIncompleteMultipartUpload = { DaysAfterInitiation: int(a.DaysAfterInitiation, `${w}.DaysAfterInitiation`) };
  }
  return out;
}

/** CloudFormation の LifecycleConfiguration -> PutBucketLifecycleConfiguration の LifecycleConfiguration。 */
export function mapLifecycle(lc: unknown): { Rules: Record<string, unknown>[] } {
  if (!isObj(lc)) throw new MapperError('LifecycleConfiguration: not an object');
  only(lc, ['Rules'], 'LifecycleConfiguration');
  const rules = lc.Rules ?? [];
  if (!Array.isArray(rules)) throw new MapperError('LifecycleConfiguration.Rules: not a list');
  return { Rules: rules.map((r: unknown, i: number) => mapRule(r, `Rules[${i}]`)) };
}

// ---------------------------------------------------------------- template helpers

/** LifecycleConfiguration を持つ最初のリソース。 */
export function lifecycleOf(template: any): { type: string; lc: any } {
  for (const res of Object.values<any>(template?.Resources ?? {})) {
    if (isObj(res?.Properties) && 'LifecycleConfiguration' in res.Properties) {
      return { type: String(res.Type ?? ''), lc: res.Properties.LifecycleConfiguration };
    }
  }
  throw new MapperError('no resource with a LifecycleConfiguration');
}

export function withLifecycle(template: any, lc: any): any {
  const t = clone(template);
  for (const res of Object.values<any>(t.Resources ?? {})) {
    if (isObj(res?.Properties) && 'LifecycleConfiguration' in res.Properties) res.Properties.LifecycleConfiguration = clone(lc);
  }
  return t;
}

// ---------------------------------------------------------------- mutants (試作 mutate.py と同じ順序・同じ値)

const CLASSES = ['STANDARD_IA', 'ONEZONE_IA', 'INTELLIGENT_TIERING', 'GLACIER_IR', 'GLACIER', 'DEEP_ARCHIVE'];
const GLOBAL_DAYS = [0, 1, 29, 30, 31, 89, 90, 91, 364, 365, 366];
const MIDNIGHT = '2030-01-01T00:00:00Z';
const TKEYS = ['Transitions', 'NoncurrentVersionTransitions'];
type Lc = { Rules: any[] };
type Gen = Iterable<readonly [string, Lc]>;

const sortedUniq = (xs: number[]) => [...new Set(xs)].sort((a, b) => a - b);
const around = (v: number) => sortedUniq([...GLOBAL_DAYS, v - 1, v + 1]).filter((x) => x !== v);

function* gNumeric(base: Lc): Gen {
  for (const [ri, rule] of base.Rules.entries()) {
    if ('ExpirationInDays' in rule) {
      for (const v of around(Number(rule.ExpirationInDays))) {
        const lc = clone(base); lc.Rules[ri].ExpirationInDays = v; yield ['numeric-boundary', lc];
      }
    }
    for (const key of TKEYS) {
      for (const [ti, t] of (rule[key] ?? []).entries()) {
        if (!('TransitionInDays' in t)) continue;
        for (const v of around(Number(t.TransitionInDays))) {
          const lc = clone(base); lc.Rules[ri][key][ti].TransitionInDays = v; yield ['numeric-boundary', lc];
        }
      }
    }
    if ('AbortIncompleteMultipartUpload' in rule) {
      for (const v of around(Number(rule.AbortIncompleteMultipartUpload.DaysAfterInitiation))) {
        const lc = clone(base); lc.Rules[ri].AbortIncompleteMultipartUpload.DaysAfterInitiation = v; yield ['numeric-boundary', lc];
      }
    }
    for (const key of ['ObjectSizeGreaterThan', 'ObjectSizeLessThan']) {
      if (!(key in rule)) continue;
      const v0 = Number(rule[key]);
      for (const v of sortedUniq([0, 1, v0 - 1, v0 + 1, 1024]).filter((x) => x !== v0)) {
        const lc = clone(base); lc.Rules[ri][key] = String(v); yield ['numeric-boundary', lc];
      }
    }
  }
}

function* gClass(base: Lc): Gen {
  for (const [ri, rule] of base.Rules.entries()) {
    for (const key of TKEYS) {
      for (const [ti, t] of (rule[key] ?? []).entries()) {
        for (const c of CLASSES) {
          if (c === t.StorageClass) continue;
          const lc = clone(base); lc.Rules[ri][key][ti].StorageClass = c; yield ['storage-class', lc];
        }
      }
    }
    if ('Transition' in rule) {
      for (const c of CLASSES) {
        if (c === rule.Transition.StorageClass) continue;
        const lc = clone(base); lc.Rules[ri].Transition.StorageClass = c; yield ['storage-class', lc];
      }
    }
  }
}

function* gReorder(base: Lc): Gen {
  for (const [ri, rule] of base.Rules.entries()) {
    for (const key of TKEYS) {
      if ((rule[key] ?? []).length >= 2) {
        const lc = clone(base); lc.Rules[ri][key].reverse(); yield ['ordering', lc];
      }
    }
  }
}

function* gFormSwap(base: Lc): Gen {
  for (const [ri, rule] of base.Rules.entries()) {
    for (const key of TKEYS) {
      for (const [ti, t] of (rule[key] ?? []).entries()) {
        if ('TransitionInDays' in t) {
          const lc = clone(base); const tr = lc.Rules[ri][key][ti];
          delete tr.TransitionInDays; tr.TransitionDate = MIDNIGHT; yield ['date-days-swap', lc];
        }
        if ('TransitionDate' in t) {
          const lc = clone(base); const tr = lc.Rules[ri][key][ti];
          delete tr.TransitionDate; tr.TransitionInDays = 90; yield ['date-days-swap', lc];
        }
      }
    }
    if ('ExpirationInDays' in rule) {
      const lc = clone(base); delete lc.Rules[ri].ExpirationInDays; lc.Rules[ri].ExpirationDate = MIDNIGHT; yield ['date-days-swap', lc];
    }
    if ('ExpirationDate' in rule) {
      const lc = clone(base); delete lc.Rules[ri].ExpirationDate; lc.Rules[ri].ExpirationInDays = 365; yield ['date-days-swap', lc];
    }
  }
}

function* gDateValue(base: Lc): Gen {
  const dates = ['2030-01-01T12:00:00Z', '2030-01-01T00:00:01Z', '2030-01-01T23:59:59Z', '2020-06-15T00:00:00Z',
    '2030-01-01T09:00:00+09:00', '2031-12-31T00:00:00Z'];
  for (const [ri, rule] of base.Rules.entries()) {
    const fields: ([string] | [string, number])[] = [];
    if ('ExpirationDate' in rule) fields.push(['ExpirationDate']);
    for (const key of TKEYS) {
      for (const [ti, t] of (rule[key] ?? []).entries()) if ('TransitionDate' in t) fields.push([key, ti]);
    }
    for (const f of fields) {
      for (const d of dates) {
        const lc = clone(base);
        const holder = f.length === 1 ? lc.Rules[ri] : lc.Rules[ri][f[0]][f[1]];
        const k = f.length === 1 ? 'ExpirationDate' : 'TransitionDate';
        if (holder[k] === d) continue;
        holder[k] = d;
        yield ['date-value', lc];
      }
    }
  }
}

const OMITTABLE = ['Id', 'Prefix', 'TagFilters', 'ObjectSizeGreaterThan', 'ObjectSizeLessThan', 'ExpirationInDays',
  'ExpirationDate', 'ExpiredObjectDeleteMarker', 'Transition', 'Transitions', 'AbortIncompleteMultipartUpload',
  'NoncurrentVersionExpirationInDays', 'NoncurrentVersionTransitions'];

function* gOmission(base: Lc): Gen {
  for (const [ri, rule] of base.Rules.entries()) {
    for (const f of OMITTABLE) {
      if (f in rule) { const lc = clone(base); delete lc.Rules[ri][f]; yield ['omission', lc]; }
    }
  }
}

function* gDuplication(base: Lc): Gen {
  for (const [ri, rule] of base.Rules.entries()) {
    for (const key of TKEYS) {
      for (const t of rule[key] ?? []) { const lc = clone(base); lc.Rules[ri][key].push(clone(t)); yield ['duplication', lc]; }
    }
    for (const t of rule.TagFilters ?? []) { const lc = clone(base); lc.Rules[ri].TagFilters.push(clone(t)); yield ['duplication', lc]; }
  }
  let lc = clone(base); lc.Rules.push(clone(lc.Rules[0])); yield ['duplication', lc];
  if ('Id' in base.Rules[0]) {
    lc = clone(base); const dup = clone(lc.Rules[0]); dup.Id = `${dup.Id}-2`; lc.Rules.push(dup); yield ['duplication', lc];
  }
}

function* gStatus(base: Lc): Gen {
  for (const [ri, rule] of base.Rules.entries()) {
    if (rule.Status === 'Enabled') { const lc = clone(base); lc.Rules[ri].Status = 'Disabled'; yield ['status-flip', lc]; }
  }
}

const GENERIC = [gNumeric, gClass, gReorder, gFormSwap, gDateValue, gOmission, gDuplication, gStatus];

function* sChain(lc: Lc, deltas: number[]): Gen {
  const rule = lc.Rules[0];
  const ts = rule.Transitions ?? [];
  if (ts.length !== 2 || !('TransitionInDays' in ts[0])) return;
  const t1 = Number(ts[0].TransitionInDays);
  for (const d of deltas) { const out = clone(lc); out.Rules[0].Transitions[1].TransitionInDays = t1 + d; yield ['chain-gap', out]; }
  if ('ExpirationInDays' in rule) {
    const t2 = Number(ts[1].TransitionInDays);
    for (const d of [-1, 0, 1, 29, 30, 31]) { const out = clone(lc); out.Rules[0].ExpirationInDays = t2 + d; yield ['chain-gap', out]; }
  }
}

const L = 'pf-s3-lifecycle-';

function* specific(ruleId: string, pass: Lc, fail: Lc): Gen {
  const replaceRule0 = (kind: string, r: any): readonly [string, Lc] => { const lc = clone(pass); lc.Rules[0] = r; return [kind, lc]; };
  if ([`${L}days-order`, `${L}min-storage-duration-chain`, `${L}transition-waterfall-order`].includes(ruleId)) {
    yield* sChain(pass, [-31, -30, -1, 0, 1, 29, 30, 31, 59, 60, 61, 89, 90, 91]);
  }
  if (ruleId === `${L}expiration-positive`) {
    for (const v of [-1, 0, 1, 2, 2147483647]) { const lc = clone(pass); lc.Rules[0].ExpirationInDays = v; yield ['numeric-boundary', lc]; }
  }
  if (ruleId === `${L}object-size-order`) {
    for (const [gt, lt] of [[0, 0], [0, 1], [1, 0], [999, 999], [1000, 999], [1000, 1001], [-1, 1000], [1024, 1024]]) {
      const lc = clone(pass); lc.Rules[0].ObjectSizeGreaterThan = String(gt); lc.Rules[0].ObjectSizeLessThan = String(lt); yield ['size-pair', lc];
    }
  }
  if (ruleId === `${L}delete-marker-exclusive`) {
    for (const c of [
      { ExpiredObjectDeleteMarker: false, ExpirationInDays: 30 },
      { ExpiredObjectDeleteMarker: true, ExpirationDate: MIDNIGHT },
      { ExpiredObjectDeleteMarker: false, ExpirationDate: MIDNIGHT },
      { ExpiredObjectDeleteMarker: false },
      { ExpiredObjectDeleteMarker: true, AbortIncompleteMultipartUpload: { DaysAfterInitiation: 7 } },
    ]) yield replaceRule0('marker-combo', { Id: 'r1', Status: 'Enabled', ...c });
  }
  if (ruleId === `${L}date-days-mix`) {
    for (const exp of ['days', 'date', 'none']) {
      for (const tr of ['days', 'date']) {
        const lc = clone(pass); const r = lc.Rules[0];
        delete r.ExpirationInDays; delete r.ExpirationDate;
        if (exp === 'days') r.ExpirationInDays = 365; else if (exp === 'date') r.ExpirationDate = MIDNIGHT;
        const t = r.Transitions[0];
        delete t.TransitionInDays; delete t.TransitionDate;
        if (tr === 'days') t.TransitionInDays = 90; else t.TransitionDate = MIDNIGHT;
        yield ['form-combo', lc];
      }
    }
  }
  if (ruleId === `${L}rule-no-action`) {
    for (const s of [
      { Status: 'Enabled', Prefix: 'logs/' },
      { Status: 'Enabled', TagFilters: [{ Key: 'env', Value: 'dev' }] },
      { Status: 'Enabled' },
      { Status: 'Enabled', ExpiredObjectDeleteMarker: true },
      { Status: 'Enabled', NoncurrentVersionExpirationInDays: 30 },
      { Status: 'Enabled', Prefix: 'logs/', ObjectSizeGreaterThan: '100' },
      { Status: 'Disabled', Prefix: 'logs/' },
    ]) yield replaceRule0('single-field-rule', s);
  }
  if (ruleId === `${L}abort-mpu-with-tag-filter`) {
    for (const v of [
      { TagFilters: [{ Key: 'env', Value: 'dev' }, { Key: 'team', Value: 'core' }] },
      { ObjectSizeGreaterThan: '100' },
      { ObjectSizeLessThan: '1000' },
      { ObjectSizeGreaterThan: '100', ObjectSizeLessThan: '1000' },
      { Prefix: 'uploads/', TagFilters: [{ Key: 'env', Value: 'dev' }] },
      {},
    ]) yield replaceRule0('filter-variant', { Id: 'r1', Status: 'Enabled', AbortIncompleteMultipartUpload: { DaysAfterInitiation: 7 }, ...v });
    for (const d of [-1, 0, 1]) {
      const lc = clone(fail); lc.Rules[0].AbortIncompleteMultipartUpload.DaysAfterInitiation = d; yield ['numeric-boundary', lc];
    }
  }
  if (ruleId === `${L}tag-key-duplicate`) {
    for (const ts of [
      [{ Key: 'env', Value: 'dev' }, { Key: 'env', Value: 'dev' }],
      [{ Key: 'env', Value: 'dev' }, { Key: 'Env', Value: 'prod' }],
      [{ Key: 'env', Value: 'dev' }, { Key: 'team', Value: 'core' }, { Key: 'env', Value: 'prod' }],
      [{ Key: 'env', Value: 'dev' }],
    ]) { const lc = clone(pass); lc.Rules[0].TagFilters = ts; yield ['tag-set', lc]; }
  }
  if (ruleId === `${L}rule-id-duplicate`) {
    const base = pass.Rules;
    let lc = clone(pass); lc.Rules[1] = clone(base[0]); yield ['id-variant', lc];
    lc = clone(pass); lc.Rules[1].Id = base[0].Id; lc.Rules[1].Status = 'Disabled'; yield ['id-variant', lc];
    lc = clone(pass); lc.Rules[1].Id = String(base[0].Id).toUpperCase(); yield ['id-variant', lc];
    lc = clone(pass); lc.Rules.push(clone(base[0])); yield ['id-variant', lc];
    lc = clone(pass); delete lc.Rules[1].Id; yield ['id-variant', lc];
  }
  if (ruleId === `${L}transition-storage-class-duplicate`) {
    for (const ts of [
      [{ StorageClass: 'GLACIER', TransitionInDays: 90 }, { StorageClass: 'GLACIER', TransitionInDays: 90 }],
      [{ StorageClass: 'GLACIER', TransitionInDays: 90 }, { StorageClass: 'GLACIER', TransitionDate: MIDNIGHT }],
      [{ StorageClass: 'GLACIER', TransitionInDays: 90 }, { StorageClass: 'DEEP_ARCHIVE', TransitionInDays: 270 },
        { StorageClass: 'GLACIER', TransitionInDays: 300 }],
    ]) { const lc = clone(pass); lc.Rules[0].Transitions = ts; yield ['class-set', lc]; }
  }
  // 試作の後に足した 3 ルール（#503）。境界の両側と、兄弟の形（別のアクションやフィルタとの組み合わせ）。
  if (ruleId === `${L}abort-mpu-days-positive`) {
    for (const d of [-1, 0, 1]) {
      for (const extra of [{}, { Prefix: 'uploads/' }, { ExpirationInDays: 30 }]) {
        yield replaceRule0('abort-days', { Id: 'r1', Status: 'Enabled', AbortIncompleteMultipartUpload: { DaysAfterInitiation: d }, ...extra });
      }
    }
  }
  if (ruleId === `${L}object-size-min`) {
    const sizes: [string | undefined, string | undefined][] = [['-1', undefined], ['0', undefined], [undefined, '0'], [undefined, '1'],
      [undefined, '-1'], ['-1', '1000'], ['0', '1'], ['-2', '-1']];
    for (const [gt, lt] of sizes) {
      const r: any = { Id: 'r1', Status: 'Enabled', ExpirationInDays: 30 };
      if (gt !== undefined) r.ObjectSizeGreaterThan = gt;
      if (lt !== undefined) r.ObjectSizeLessThan = lt;
      yield replaceRule0('size-min', r);
    }
  }
  if (ruleId === `${L}date-order`) {
    const day = (d: number) => `2030-01-${String(d).padStart(2, '0')}T00:00:00Z`;
    for (const [exp, tr, singular] of [[1, 1, false], [1, 1, true], [1, 2, false], [2, 1, false], [2, 1, true], [3, 2, false]] as const) {
      const r: any = { Id: 'r1', Status: 'Enabled', ExpirationDate: day(exp) };
      const t = { StorageClass: 'GLACIER', TransitionDate: day(tr) };
      if (singular) r.Transition = t; else r.Transitions = [t];
      yield replaceRule0('date-pair', r);
    }
    const lc = clone(pass);
    lc.Rules[0].Transitions = [{ StorageClass: 'STANDARD_IA', TransitionDate: day(1) }, { StorageClass: 'GLACIER', TransitionDate: day(2) }];
    lc.Rules[0].ExpirationDate = day(2);
    yield ['date-pair', lc];
  }
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, S3Client>();
function s3(conn: EmulatorConnection): S3Client {
  let c = clients.get(conn);
  if (!c) {
    c = new S3Client({ ...clientConfig(conn), forcePathStyle: true, disableS3ExpressSessionAuth: true });
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let type: string;
  let input: { Rules: Record<string, unknown>[] };
  try {
    const found = lifecycleOf(template);
    type = found.type;
    input = mapLifecycle(found.lc);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = s3(conn);
  const directory = type === 'AWS::S3Express::DirectoryBucket';
  const bucket = `pfe-${randomBytes(8).toString('hex')}${directory ? '--use1-az4--x-s3' : ''}`;
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  try {
    await client.send(new CreateBucketCommand(directory
      ? {
        Bucket: bucket,
        CreateBucketConfiguration: {
          Location: { Type: 'AvailabilityZone', Name: 'use1-az4' },
          Bucket: { DataRedundancy: 'SingleAvailabilityZone', Type: 'Directory' },
        },
      }
      : { Bucket: bucket }));
  } catch (e) {
    return fail('create_bucket', e);
  }
  try {
    try {
      await client.send(new PutBucketLifecycleConfigurationCommand({ Bucket: bucket, LifecycleConfiguration: input as any }));
    } catch (e) {
      const se = serviceError(e);
      if (!se) return fail('put', e);
      if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
    }
    let got: any;
    try {
      got = await client.send(new GetBucketLifecycleConfigurationCommand({ Bucket: bucket }));
    } catch (e) {
      return fail('get', e);
    }
    return { outcome: 'accepted', roundTripMismatches: subsetMismatches(canonicalJson(input), canonicalJson({ Rules: got.Rules ?? [] })) };
  } finally {
    await client.send(new DeleteBucketCommand({ Bucket: bucket })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- known gaps

export const KNOWN_GAPS: KnownGap[] = [{
  id: 's3-lifecycle-expired-object-delete-marker-false',
  why: 'ExpiredObjectDeleteMarker: false next to ExpirationInDays/ExpirationDate. The S3 API rejects the explicit false '
    + '(MalformedXML), but CloudFormation does not forward a false ExpiredObjectDeleteMarker to the API, so the template '
    + 'deploys. The mapper sends what the template says, so this is an API-vs-CloudFormation difference, not a missed rule.',
  evidence: 'real S3 API PutBucketLifecycleConfiguration MalformedXML 2026-12-09; CloudFormation CREATE_COMPLETE in monthly-verify 48272550127',
  matches(apiInput, emu) {
    if (emu.outcome !== 'rejected' || emu.errorCode !== 'MalformedXML') return false;
    return ((apiInput as any)?.Rules ?? []).some((r: any) => r?.Expiration?.ExpiredObjectDeleteMarker === false
      && (r.Expiration.Days !== undefined || r.Expiration.Date !== undefined));
  },
}];

// ---------------------------------------------------------------- family

export const s3Lifecycle: ApiFamily = {
  name: 's3-lifecycle',
  resourceTypes: ['AWS::S3::Bucket', 'AWS::S3Express::DirectoryBucket'],
  selectRules: (ids) => ids.filter((id) => /^pf-s3(express)?-lifecycle-/.test(id)).sort(),
  translationLoss: {
    // CloudFormation の単数 Transition と複数 Transitions の区別は、S3 API の入力モデル（リストだけ）に無い。
    // マッパーが必ず合流させるので fail プローブは正しい入力と区別できず、受理されてもエミュレータの盲目ではない。
    // このルールは API 直叩きでは原理的に測れない（CloudFormation のスキーマ側でしか起きない制約）。
    [`${L}transition-singular-plural-exclusive`]: 'fail probe accepted, but the CloudFormation singular/plural Transition '
      + 'distinction cannot be expressed in the S3 API input (the mapper merges them: translation loss), so this is not '
      + 'emulator blindness; the rule is out of scope for a direct-API oracle by construction',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput: (template) => mapLifecycle(lifecycleOf(template).lc),
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    const passLc = lifecycleOf(pass).lc;
    const failLc = lifecycleOf(fail).lc;
    yield ['base-pass', pass];
    yield ['base-fail', withLifecycle(pass, failLc)];
    for (const g of GENERIC) for (const [kind, lc] of g(passLc)) yield [kind, withLifecycle(pass, lc)];
    for (const [kind, lc] of specific(ruleId, passLc, failLc)) yield [kind, withLifecycle(pass, lc)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const lc = lifecycleOf(template).lc;
    const rules: any[] = lc.Rules ?? [];
    const v = (n: any): Mutant => ['', withLifecycle(template, n)];
    if (rules.length > 1) {
      for (let i = 0; i < rules.length; i++) { const n = clone(lc); n.Rules.splice(i, 1); yield [`remove rule[${i}]`, v(n)[1]]; }
    }
    for (const [ri, rule] of rules.entries()) {
      for (const f of OMITTABLE) {
        if (f in rule) { const n = clone(lc); delete n.Rules[ri][f]; yield [`remove rule[${ri}].${f}`, v(n)[1]]; }
      }
      for (const key of [...TKEYS, 'TagFilters']) {
        const xs = rule[key] ?? [];
        if (!Array.isArray(xs) || xs.length <= 1) continue;
        for (let i = 0; i < xs.length; i++) { const n = clone(lc); n.Rules[ri][key].splice(i, 1); yield [`remove rule[${ri}].${key}[${i}]`, v(n)[1]]; }
      }
    }
  },
  focus: (template) => lifecycleOf(template).lc,
};
