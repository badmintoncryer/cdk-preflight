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
 * 主張の多くは無害（制約がその値に関係しない）なので、まずは一覧を出すだけ（ゲートにしない）。
 *
 *   curl -o /tmp/schema.zip https://schema.cloudformation.us-east-1.amazonaws.com/CloudformationSchema.zip && unzip -d /tmp/schema /tmp/schema.zip
 *   npx ts-node --transpile-only --project test/tsconfig.json scripts/variant-sweep.ts <schema-dir> [rule-id|service ...] > variants.tsv
 *
 * 出力: <rule-id> <type> <path> <fail の値> <替えた値>（ルールが鳴り続けた組だけ。enum の無い否定の条件は "*"）
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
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

if (require.main === module) {
  const [schemaDir, ...filters] = process.argv.slice(2);
  if (!schemaDir) throw new Error('usage: variant-sweep.ts <schema-dir> [rule-id|service ...]');
  const claims = variantClaims(schemaDir, filters, (s) => console.error(s));
  for (const c of claims) console.log([c.rule, c.type, c.path, c.from, c.to].join('\t'));
  const rules = new Set(claims.map((c) => c.rule));
  console.error(`-- ${claims.length} variant claims from ${rules.size} rules`);
}
