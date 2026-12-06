/**
 * 分岐スイープ: fail テンプレートが通っていない violation ブロック（分岐）を数える。
 *
 * ルールの violation ブロックはそれぞれが「この形ならデプロイが落ちる」という主張で、実機ゲートと月次の検証が
 * デプロイするのは fail テンプレートだけ。fail テンプレートがどのブロックも通らないブロックは、一度も実機で
 * 測られていないうえ、AWS 側が制約を緩めても月次の検証に BROKEN として出てこない（#461: Aurora PostgreSQL の
 * 上限は MySQL の fail テンプレートしか無く、384 への引き上げに気づけなかった）。
 *
 * 各ルールの rule.rego を、ブロック k だけを残して残りのブロックの頭（`violation contains`）を使われない名前に
 * 付け替えた変異体にし、ライブラリと一緒にエンジンに載せて fail テンプレートを評価する。ルールが鳴らなければ
 * ブロック k は測られていない。
 *
 * 分岐ごとの fail テンプレート（templates/fail.<name>.template.json）も数える。どれか 1 枚で鳴ればそのブロックは測られている。
 * `test/rules.test.ts` の個別ケースは数えない。実機に出るのは fail テンプレートだけだから。
 * WARN のブロックは数えない。synth を止めないので、AWS 側が緩めても利用者の CI は落ちない。
 *
 *   npx ts-node --transpile-only --project test/tsconfig.json scripts/branch-sweep.ts [rule-id|service ...]  （全行を出す）
 *   ... scripts/branch-sweep.ts --check   （CI: rules/_branch-baseline.txt と突き合わせる）
 *
 * 出力: <rule-id> <測っていないブロック数>/<ブロック数> <測っていないブロックの番号（1 から）>
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { deployEnvironmentModule, loadEngine, mergeRuleModules, validateTemplate } from '../src/private/enforce';
import { failVariants } from './bundle-rules';
import { BUNDLED_LIBS, BUNDLED_RULES } from '../src/rules.generated';

const ROOT = path.join(__dirname, '..');
export const BASELINE = path.join(ROOT, 'rules', '_branch-baseline.txt');
const ACCOUNT = '123456789012';
const HEAD = /^violation contains /gm;

export interface BranchResult {
  readonly rule: string;
  readonly blocks: number;
  /** fail テンプレートで鳴らないブロックの番号（1 から） */
  readonly unmeasured: number[];
}

/** ブロック k（0 から）だけを violation に残した rego。 */
export function keepOnly(rego: string, k: number): string {
  let i = -1;
  return rego.replace(HEAD, () => {
    i++;
    return i === k ? 'violation contains ' : `_pf_branchsweep_off_${i} contains `;
  });
}

export function blockCount(rego: string): number {
  return (rego.match(HEAD) ?? []).length;
}

/** 各ブロックが WARN か（頭の make_diag_full の第 2 引数）。WARN は synth を止めないので、測っていなくても誤検知にならない。 */
export function warnBlocks(rego: string): boolean[] {
  return rego.split(HEAD).slice(1).map((b) => /^make_diag_full\(\s*"[^"]*",\s*"WARN"/.test(b));
}

/**
 * The region the bench deploys a rule's fail templates in (meta.benchRegion, else ap-northeast-1, as
 * bench/verify-all.sh reads it). A block that compares against the deploy region fires or not by region,
 * so judging it in the harness region would count a block as measured that the real deploy never takes.
 */
export function benchRegion(ruleDir: string): string {
  const meta = fs.readFileSync(path.join(ruleDir, 'meta.yaml'), 'utf8');
  return meta.match(/^benchRegion:\s*([a-z0-9-]+)\s*$/m)?.[1] ?? 'ap-northeast-1';
}

export function branchResults(filters: string[] = [], log: (s: string) => void = () => {}): BranchResult[] {
  const engine = loadEngine();
  const libs = BUNDLED_LIBS.map((l) => ({ name: l.name, content: l.rego }));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cdkpf-branch-'));
  const rules = BUNDLED_RULES.filter((r) => !r.supersededBy && blockCount(r.rego) > 1
    && (filters.length === 0 || filters.some((f) => r.id === f || r.service === f)));
  const out: BranchResult[] = [];
  let prev: any;
  rules.forEach((rule, n) => {
    if (n % 50 === 0) log(`${n}/${rules.length}`);
    const tdir = path.join(ROOT, 'rules', rule.service, rule.id, 'templates');
    const region = benchRegion(path.dirname(tdir));
    const files = ['fail.template.json', ...failVariants(fs.readdirSync(tdir)).map((n) => `fail.${n}.template.json`)].map((f, j) => {
      const dst = path.join(tmp, `t${j}.json`);
      fs.copyFileSync(path.join(tdir, f), dst);
      return dst;
    });
    const blocks = blockCount(rule.rego);
    const warn = warnBlocks(rule.rego);
    const unmeasured: number[] = [];
    for (let k = 0; k < blocks; k++) {
      if (warn[k]) continue;
      prev?.free?.();
      // 同じサービスのルールは 1 つのモジュールとして読まれる（ほかのルールの補助を使うルールがある）。対象だけ変異体に替える。
      const service = BUNDLED_RULES.filter((r) => r.service === rule.service && !r.supersededBy)
        .map((r) => (r.id === rule.id ? { ...r, rego: keepOnly(r.rego, k) } : r));
      const e = new engine.RegoEngine({
        customRules: [...libs, ...mergeRuleModules(service), deployEnvironmentModule(region, ACCOUNT)],
      });
      prev = e;
      const fires = files.some((file) => {
        const ds: any[] = validateTemplate(e, new engine.TemplateFile(file), {
          disableBuiltinRules: true, pseudoParameterOverrides: { accountId: ACCOUNT, region },
        }).diagnostics ?? [];
        return ds.some((d) => d.source === 'CUSTOM' && d.ruleId === rule.id);
      });
      if (!fires) unmeasured.push(k + 1);
    }
    out.push({ rule: rule.id, blocks, unmeasured });
  });
  prev?.free?.();
  fs.rmSync(tmp, { recursive: true, force: true });
  return out;
}

/** ベースライン: <rule-id> <測っていないブロック数>。数はルールごとに増やせない。載っていないルールは 0 でなければならない。 */
export function readBaseline(file = BASELINE): Map<string, number> {
  const m = new Map<string, number>();
  if (!fs.existsSync(file)) return m;
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const t = line.replace(/#.*/, '').trim();
    if (!t) continue;
    const [id, n] = t.split(/\s+/);
    m.set(id, Number(n));
  }
  return m;
}

export function checkAgainst(results: BranchResult[], baseline: Map<string, number>): { over: string[]; stale: string[] } {
  const over: string[] = [];
  const stale: string[] = [];
  const seen = new Set<string>();
  for (const r of results) {
    seen.add(r.rule);
    const allowed = baseline.get(r.rule) ?? 0;
    if (r.unmeasured.length > allowed) {
      over.push(`${r.rule}: ${r.unmeasured.length} of ${r.blocks} blocks never fire on the fail template (blocks ${r.unmeasured.join(', ')}); `
        + `allowed ${allowed}. Add a resource to the fail template that reaches each block, so the real-deploy gate measures it.`);
    } else if (r.unmeasured.length < allowed) {
      stale.push(`${r.rule}: ${r.unmeasured.length} unmeasured now, baseline says ${allowed}; lower it in rules/_branch-baseline.txt`);
    }
  }
  for (const id of baseline.keys()) {
    if (!seen.has(id)) stale.push(`${id}: no longer a multi-block rule; remove it from rules/_branch-baseline.txt`);
  }
  return { over, stale };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const check = args.includes('--check');
  const write = args.includes('--write-baseline');
  const filters = args.filter((a) => !a.startsWith('--'));
  const results = branchResults(filters, (s) => console.error(s));
  if (write) {
    const head = fs.existsSync(BASELINE)
      ? fs.readFileSync(BASELINE, 'utf8').split('\n').filter((l) => l.startsWith('#')).join('\n') + '\n'
      : '';
    const body = results.filter((r) => r.unmeasured.length > 0).map((r) => `${r.rule} ${r.unmeasured.length}`).join('\n');
    fs.writeFileSync(BASELINE, head + body + '\n');
  }
  if (!check) {
    for (const r of results) if (r.unmeasured.length) console.log(`${r.rule}\t${r.unmeasured.length}/${r.blocks}\t${r.unmeasured.join(',')}`);
    const n = results.filter((r) => r.unmeasured.length).length;
    const b = results.reduce((s, r) => s + r.unmeasured.length, 0);
    console.error(`-- ${results.length} multi-block rules, ${n} with unmeasured blocks, ${b} unmeasured blocks`);
  } else {
    const { over, stale } = checkAgainst(results, readBaseline());
    for (const s of stale) console.error(`stale: ${s}`);
    for (const o of over) console.error(`FAIL: ${o}`);
    if (over.length || stale.length) process.exit(1);
    console.error(`-- branch sweep: ${results.length} multi-block rules, baseline holds`);
  }
  process.exit(0);
}
