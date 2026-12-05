/**
 * 変種スイープ（試走）: 「兄弟の変種まで広げすぎる」誤検知を探す。
 *
 * コーパスで見つかった誤検知のうち、ルールが測った変種の外まで効いていたもの（SQS の下限を Kafka の
 * マッピングに当てた、HTTP API の形式を WebSocket に当てた、NO_ARTIFACTS で測った制約を CODEPIPELINE に
 * 当てた等）は、fail/pass の組からも省略・参照スイープからも見えない。たまたまコーパスに兄弟が居たときだけ見つかる。
 *
 * ここでは各ルールの fail テンプレートの、ルールが見るリソースの文字列プロパティのうち、レジストリスキーマが
 * enum で値を閉じているもの（種類を決める値）を、ほかの enum 値に 1 つずつ替える。替えてもルールが同じ
 * リソースで鳴り続ければ、それは「その変種でもデプロイが落ちる」という主張。fail テンプレートが測ったのは
 * 元の値だけなので、主張の根拠は無い。
 *
 * enum の無い文字列（CodeBuild の Artifacts.Type など、スキーマが説明文でしか値を挙げないもの）は
 * 兄弟の値が分からない。#456 はこの形で、enum だけを見る版には見えなかった。そこで、ルールの rego に
 * 書かれた文字列リテラルのどれかに替えると黙り、どれでもない値（PfOtherValue）に替えると鳴り続ける
 * プロパティを出す。「書いた値以外は全部落ちる」という否定の条件（t != "S3"）で、測った値の外まで
 * 一般化している印。to には "*" を書く。
 *
 * 主張の多くは無害（制約がその値に関係しない）。2026-12-05 時点の主張は rules/_variant-baseline.txt に
 * 凍結し、--check はそれ以外の主張を落とす（新しいルールは 0 本）。本当にその変種でも落ちる（測った、
 * またはドキュメントが変種を問わないと書いている）なら meta.yaml の variants に { path, to, why } で書く。
 * --since <ref> を付けると、<ref> から変わったルールだけを測る（CI の corpus ジョブはこれ。全量は 1 CPU で約 50 分）。
 *
 *   curl -o /tmp/schema.zip https://schema.cloudformation.us-east-1.amazonaws.com/CloudformationSchema.zip && unzip -d /tmp/schema /tmp/schema.zip
 *   npx ts-node --transpile-only --project test/tsconfig.json scripts/variant-sweep.ts <schema-dir> [rule-id|service ...] > variants.tsv
 *
 *   ... scripts/variant-sweep.ts <schema-dir> --check [--since <ref>] [rule-id|service ...]
 *   ... scripts/variant-sweep.ts <schema-dir> --write-baseline   （全ルール。凍結し直すときだけ）
 *
 * 出力: <rule-id> <type> <path> <fail の値> <替えた値>（ルールが鳴り続けた組だけ。enum の無い否定の条件は "*"）
 */
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as YAML from 'yaml';
import { deployEnvironmentModule, loadEngine, mergeRuleModules, validateTemplate } from '../src/private/enforce';
import { BUNDLED_LIBS, BUNDLED_RULES } from '../src/rules.generated';
import { propertyPaths } from './omission-sweep';

const ROOT = path.join(__dirname, '..');

/** 型名 -> レジストリスキーマ。 */
export function readSchemas(dir: string): Map<string, any> {
  const out = new Map<string, any>();
  for (const f of fs.readdirSync(dir)) {
    if (!f.endsWith('.json')) continue;
    try {
      const s = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
      if (typeof s.typeName === 'string') out.set(s.typeName, s);
    } catch {
      // 読めないスキーマは飛ばす
    }
  }
  return out;
}

function deref(schema: any, node: any, depth = 0): any {
  if (!node || depth > 8) return node;
  if (typeof node.$ref === 'string' && node.$ref.startsWith('#/definitions/')) {
    return deref(schema, schema.definitions?.[node.$ref.slice('#/definitions/'.length)], depth + 1);
  }
  return node;
}

/** "A.0.B" のプロパティが enum で閉じていればその値（2 つ以上のときだけ）。 */
export function enumAt(schema: any, p: string): string[] | undefined {
  let node: any = { properties: schema.properties };
  for (const seg of p.split('.')) {
    node = deref(schema, node);
    if (!node) return undefined;
    if (/^\d+$/.test(seg)) {
      node = node.items;
    } else {
      node = node.properties?.[seg];
    }
  }
  node = deref(schema, node);
  const e = node?.enum;
  return Array.isArray(e) && e.length > 1 && e.every((v: unknown) => typeof v === 'string') ? e : undefined;
}

function getAt(obj: any, p: string): unknown {
  return p.split('.').reduce((o, s) => (o == null ? undefined : o[s]), obj);
}

function setAt(obj: any, p: string, v: unknown): any {
  const copy = JSON.parse(JSON.stringify(obj));
  const segs = p.split('.');
  let cur = copy;
  for (const s of segs.slice(0, -1)) cur = cur?.[s];
  if (cur && typeof cur === 'object') cur[segs[segs.length - 1]] = v;
  return copy;
}

export interface VariantClaim {
  readonly rule: string;
  readonly type: string;
  readonly path: string;
  readonly from: string;
  readonly to: string;
}

export function variantClaims(schemaDir: string, filters: string[] = [], log: (s: string) => void = () => {}): VariantClaim[] {
  const schemas = readSchemas(schemaDir);
  const engine = loadEngine();
  const engines = new Map<string, any>();
  const engineFor = (region: string) => {
    if (!engines.has(region)) {
      engines.set(region, new engine.RegoEngine({
        customRules: [...BUNDLED_LIBS.map((l) => ({ name: l.name, content: l.rego })), ...mergeRuleModules(BUNDLED_RULES),
          deployEnvironmentModule(region, '123456789012')],
      }));
    }
    return engines.get(region);
  };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cdkpf-variant-'));
  const file = path.join(tmp, 't.json');
  const fires = (tpl: unknown, rule: string, logicalId: string, region: string): boolean => {
    fs.writeFileSync(file, JSON.stringify(tpl));
    let ds: any[];
    try {
      ds = validateTemplate(engineFor(region), new engine.TemplateFile(file), {
        disableBuiltinRules: true, pseudoParameterOverrides: { accountId: '123456789012', region },
      }).diagnostics ?? [];
    } catch (e) {
      // 評価エラーはパック全体を止めるので、それ自体を報告して続ける（落ちたエンジンは作り直す）
      log(`eval error on a variant of ${rule}: ${String(e).replace(/\s+/g, ' ').slice(0, 300)}\n${JSON.stringify(tpl)}`);
      for (const x of engines.values()) x.free?.();
      engines.clear();
      return false;
    }
    return ds.some((d) => d.source === 'CUSTOM' && d.ruleId === rule && d.entity?.logicalId === logicalId);
  };
  const rules = BUNDLED_RULES.filter((r) => !r.supersededBy
    && (filters.length === 0 || filters.some((f) => r.id === f || r.service === f)));
  const out: VariantClaim[] = [];
  rules.forEach((rule, i) => {
    if (i % 200 === 0) log(`${i}/${rules.length}`);
    const region = rule.fixtureRegion ?? 'us-east-1';
    const tpl = JSON.parse(fs.readFileSync(path.join(ROOT, 'rules', rule.service, rule.id, 'templates', 'fail.template.json'), 'utf8'));
    const named = [...new Set([...fs.readFileSync(path.join(ROOT, 'rules', rule.service, rule.id, 'rule.rego'), 'utf8')
      .matchAll(/"([A-Za-z0-9_.:-]+)"/g)].map((m) => m[1]).filter((v) => !v.startsWith('__')))];
    for (const [logicalId, res] of Object.entries<any>(tpl.Resources ?? {})) {
      if (!rule.resourceTypes.includes(res?.Type)) continue;
      const schema = schemas.get(res.Type);
      if (!schema || !res.Properties) continue;
      if (!fires(tpl, rule.id, logicalId, region)) continue; // この資源では鳴っていない（足場）
      for (const p of propertyPaths(res.Properties)) {
        const from = getAt(res.Properties, p);
        if (typeof from !== 'string') continue;
        const values = enumAt(schema, p);
        if (!values) {
          // enum の無い文字列: ルールが名前で挙げた値のどれかで黙り、それ以外の値で鳴り続けるか
          const at = `Resources.${logicalId}.Properties.${p}`;
          if (!fires(setAt(tpl, at, 'PfOtherValue'), rule.id, logicalId, region)) continue;
          if (named.some((v) => v !== from && !fires(setAt(tpl, at, v), rule.id, logicalId, region))) {
            out.push({ rule: rule.id, type: res.Type, path: p, from, to: '*' });
          }
          continue;
        }
        if (!values.includes(from)) continue;
        for (const to of values) {
          if (to === from) continue;
          const mutant = setAt(tpl, `Resources.${logicalId}.Properties.${p}`, to);
          if (fires(mutant, rule.id, logicalId, region)) out.push({ rule: rule.id, type: res.Type, path: p, from, to });
        }
      }
    }
  });
  fs.rmSync(tmp, { recursive: true, force: true });
  return out;
}

export const BASELINE = path.join(ROOT, 'rules', '_variant-baseline.txt');

/** タブ区切りの 1 行に収まるよう、値の中の \\ / 改行 / タブを逃がす（MSK の ServerProperties は複数行）。 */
export function esc(v: string): string {
  return v.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t');
}

/** 主張の鍵。from も含める（fail テンプレートの値が変われば別の主張）。 */
export function claimKey(c: Pick<VariantClaim, 'rule' | 'path' | 'from' | 'to'>): string {
  return [c.rule, c.path, esc(c.from), esc(c.to)].join('\t');
}

export function readBaseline(file = BASELINE): Set<string> {
  const out = new Set<string>();
  if (!fs.existsSync(file)) return out;
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim() || line.startsWith('#')) continue;
    out.add(line.split('\t').slice(0, 4).join('\t'));
  }
  return out;
}

/** meta.yaml の variants（宣言した主張）。鍵は rule / path / to（from は問わない）。 */
export function declaredVariants(): Set<string> {
  const out = new Set<string>();
  for (const r of BUNDLED_RULES) {
    const meta = YAML.parse(fs.readFileSync(path.join(ROOT, 'rules', r.service, r.id, 'meta.yaml'), 'utf8'));
    const vs = meta?.variants;
    if (vs === undefined) continue;
    if (!Array.isArray(vs)) throw new Error(`${r.id}: meta.variants must be a list of { path, to, why }`);
    for (const v of vs) {
      if (typeof v?.path !== 'string' || typeof v?.to !== 'string' || typeof v?.why !== 'string' || !v.why.trim()) {
        throw new Error(`${r.id}: each meta.variants entry needs path, to and a non-empty why`);
      }
      out.add([r.id, v.path, v.to].join('\t'));
    }
  }
  return out;
}

export function isDeclared(c: VariantClaim, declared: Set<string>): boolean {
  return declared.has([c.rule, c.path, c.to].join('\t'));
}

/**
 * 主張をベースラインと宣言に照らす。over は凍結にも宣言にも無い主張、stale は測ったルールの凍結行のうち
 * もう出ないもの（凍結は減らす一方なので、消して詰める）。
 */
export function checkClaims(claims: VariantClaim[], measured: Set<string>, baseline: Set<string>, declared: Set<string>):
{ over: VariantClaim[]; stale: string[] } {
  const over = claims.filter((c) => !baseline.has(claimKey(c)) && !isDeclared(c, declared));
  const seen = new Set(claims.map(claimKey));
  const stale = [...baseline].filter((k) => measured.has(k.split('\t')[0]) && !seen.has(k));
  return { over, stale };
}

/** <ref> から変わったルール（rules/<service>/<id>/ の下に差分があるもの）。 */
export function changedRules(ref: string): string[] {
  const out = execFileSync('git', ['diff', '--name-only', ref, '--', 'rules/'], { cwd: ROOT, encoding: 'utf8' });
  const ids = new Set<string>();
  for (const f of out.split('\n')) {
    const m = /^rules\/[^_/][^/]*\/([^/]+)\//.exec(f);
    if (m) ids.add(m[1]);
  }
  return [...ids].filter((id) => BUNDLED_RULES.some((r) => r.id === id));
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const flag = (f: string) => args.includes(f);
  // --changed は CI 用: base は CDKPF_VARIANT_BASE（既定 origin/main）、スキーマは CDKPF_SCHEMA_DIR。
  // projen の exec は ${VAR:-default} を展開しないので、環境変数はここで読む。
  const since = args.includes('--since') ? args[args.indexOf('--since') + 1]
    : flag('--changed') ? (process.env.CDKPF_VARIANT_BASE ?? 'origin/main') : undefined;
  const positional = args.filter((a, i) => !a.startsWith('--') && args[i - 1] !== '--since');
  const [schemaDir, ...rest] = positional.length ? positional : [process.env.CDKPF_SCHEMA_DIR ?? '/tmp/cfn-schema'];
  if (!schemaDir) throw new Error('usage: variant-sweep.ts <schema-dir> [--check [--since <ref>] | --write-baseline] [rule-id|service ...]');
  let filters = rest;
  if (since) {
    filters = changedRules(since);
    console.error(`-- ${filters.length} rules changed since ${since}${filters.length ? `: ${filters.join(' ')}` : ''}`);
    if (filters.length === 0) process.exit(0);
  }
  const claims = variantClaims(schemaDir, filters, (s) => console.error(s));
  if (flag('--write-baseline')) {
    if (filters.length) throw new Error('--write-baseline measures every rule; drop the filters');
    const declared = declaredVariants();
    const head = fs.existsSync(BASELINE)
      ? fs.readFileSync(BASELINE, 'utf8').split('\n').filter((l) => l.startsWith('#')).join('\n') + '\n'
      : '';
    const body = claims.filter((c) => !isDeclared(c, declared)).map(claimKey).sort().join('\n');
    fs.writeFileSync(BASELINE, head + body + '\n');
  }
  if (flag('--check')) {
    const measured = new Set(BUNDLED_RULES.filter((r) => filters.length === 0 || filters.some((f) => r.id === f || r.service === f)).map((r) => r.id));
    const { over, stale } = checkClaims(claims, measured, readBaseline(), declaredVariants());
    for (const s of stale) console.error(`stale: ${s.replace(/\t/g, ' ')}: no longer claimed; delete the line from rules/_variant-baseline.txt`);
    for (const c of over) {
      console.error(`FAIL: ${c.rule}: still fires on ${c.type} when ${c.path} is ${c.to === '*' ? 'any value the rego does not name' : `'${c.to}'`} `
        + `instead of '${c.from}', which the fail template never measured. Narrow the rule to the variant it measured, `
        + 'or, if the constraint really holds there too, add { path, to, why } to meta.yaml variants (AGENTS.md "Variant sweep").');
    }
    if (over.length || stale.length) process.exit(1);
    console.error(`-- variant sweep: ${measured.size} rules, ${claims.length} claims, all frozen or declared`);
    process.exit(0);
  }
  for (const c of claims) console.log([c.rule, c.type, c.path, esc(c.from), esc(c.to)].join('\t'));
  const rules = new Set(claims.map((c) => c.rule));
  console.error(`-- ${claims.length} variant claims from ${rules.size} rules`);
  process.exit(0);
}
