/**
 * ルール探索・実装パイプラインのローカル判定を 1 プロセスにまとめたもの。
 *
 * エンジン（WASM）の初期化と rego のコンパイルが重いので、テンプレートを 1 枚ずつ
 * `ts-node -e` で回すと 1 件あたり数十秒かかり、往復ごとにヒアドキュメントを打ち直す
 * ぶんのトークンも乗る。ここに固定コマンドとして置いて、まとめて回してサマリ行だけ返す。
 *
 *   guard <path...>   素のエンジン（カスタムルール無し）に掛ける＝重複ガード。
 *                     ERROR/FATAL が出た候補はルールにしない。ディレクトリ可。
 *   check [rule-id | service ...]
 *                     rules/ を直接読み（bundle-rules もmeta 検証も通さない）1 エンジンに
 *                     全ルールを載せて fail/pass フィクスチャを判定する。meta.yaml の
 *                     evidence がまだ無い実装途中でも回せるのが `projen bundle-rules
 *                     && jest` との違い。仕上げの全緑確認は従来どおり jest 側の責務。
 *
 * 例: npx ts-node --transpile-only --project test/tsconfig.json scripts/rule-check.ts check iam
 */
import * as fs from 'fs';
import * as path from 'path';
import * as YAML from 'yaml';
import { deployEnvironmentModule, engineVersion, isSuperseded, loadEngine, validateTemplate } from '../src/private/enforce';
import type { BundledRuleData } from '../src/rules.generated';
import { collectLibs, readRegressions, regressionFile, type SupersededBy, uncoveredFindings } from './bundle-rules';

interface Diagnostic {
  readonly ruleId: string;
  readonly severity: string;
  readonly source?: string;
  readonly message?: string;
  readonly propertyPath?: string;
  readonly entity?: { readonly logicalId?: string };
}

const ROOT = path.join(__dirname, '..');
const REGION = process.env.PF_REGION ?? 'us-east-1';
const ACCOUNT = process.env.PF_ACCOUNT ?? '123456789012';

const engine = loadEngine();
const VERSION = engineVersion();
if (!engine) throw new Error('engine not resolvable (needs aws-cdk-lib >= 2.267.0)');

const blockers = (ds: Diagnostic[]) =>
  ds.filter((d) => d.source !== 'CUSTOM' && (d.severity === 'ERROR' || d.severity === 'FATAL'));

function evaluate(inst: any, file: string, region: string = REGION): Diagnostic[] {
  const report = validateTemplate(inst, new engine.TemplateFile(file), {
    pseudoParameterOverrides: { accountId: ACCOUNT, region },
  });
  return (report.diagnostics ?? []) as Diagnostic[];
}

function templates(paths: string[]): string[] {
  const out: string[] = [];
  for (const p of paths) {
    if (fs.statSync(p).isDirectory()) {
      out.push(...fs.readdirSync(p).filter((f) => f.endsWith('.json')).sort().map((f) => path.join(p, f)));
    } else {
      out.push(p);
    }
  }
  return out;
}

/** 素のエンジンに掛けて、止まる候補を落とす。 */
function guard(paths: string[]): number {
  // カスタムルールを 1 本も載せない＝素のエンジン（載せる場合は violation を定義する
  // モジュールが要る。deploy_environment だけ渡すと評価器がパッケージを解決できない）。
  const inst = new engine.RegoEngine({});
  let blocked = 0;
  for (const file of templates(paths)) {
    const b = blockers(evaluate(inst, file));
    if (b.length === 0) {
      console.log(`clean  ${path.basename(file)}`);
    } else {
      blocked++;
      console.log(`BLOCK  ${path.basename(file)}  ${b.map((d) => `${d.ruleId}/${d.severity}`).join(' ')}`);
    }
  }
  console.log(`-- ${templates(paths).length} templates, ${blocked} blocked by the bare engine (= drop these candidates)`);
  return 0;
}

interface RuleDir { id: string; service: string; dir: string; rego: string; fixtureRegion?: string; supersededBy?: SupersededBy }

function collect(filters: string[]): RuleDir[] {
  const rulesDir = path.join(ROOT, 'rules');
  const out: RuleDir[] = [];
  for (const service of fs.readdirSync(rulesDir).sort()) {
    const sdir = path.join(rulesDir, service);
    if (service.startsWith('_') || !fs.statSync(sdir).isDirectory()) continue;
    for (const id of fs.readdirSync(sdir).sort()) {
      const dir = path.join(sdir, id);
      const rego = path.join(dir, 'rule.rego');
      if (!fs.existsSync(rego)) continue;
      // meta.yaml はまだ無いことがある（evidence 前の実装途中でも回せるのがこのコマンドの趣旨）。
      const metaPath = path.join(dir, 'meta.yaml');
      const meta = fs.existsSync(metaPath) ? YAML.parse(fs.readFileSync(metaPath, 'utf8')) : undefined;
      out.push({ id, service, dir, rego: fs.readFileSync(rego, 'utf8'), fixtureRegion: meta?.fixtureRegion, supersededBy: meta?.supersededBy });
    }
  }
  if (filters.length === 0) return out;
  return out.filter((r) => filters.some((f) => r.id === f || r.service === f || r.id.includes(f)));
}

/**
 * fail が自分のルールで鳴るか / pass が全ルール無音か / どちらもエンジンに止められないか。
 * pass は「全ルール無音」でなければならないので、対象を絞っても全ルールを載せて評価する。
 */
function check(filters: string[]): number {
  // 打ち間違えた id は 0 本に絞られ、「0 NG」で緑に見える
  if (filters.length > 0 && collect(filters).length === 0) {
    console.error(`no rule matches ${filters.join(' ')}`);
    return 2;
  }
  const libs = collectLibs(ROOT).map((l) => ({ name: l.name, content: l.rego }));
  const all = collect([]);
  // deploy_region はエンジンにモジュールとして焼き込むので、リージョンごとに 1 エンジン要る。
  // 対象に fixtureRegion 付きルールが無ければ 1 本しか作らない（初期化が重い）。
  const engines = new Map<string, any>();
  const engineFor = (region: string) => {
    if (!engines.has(region)) {
      engines.set(region, new engine.RegoEngine({
        customRules: [...libs, ...all.map((r) => ({ name: r.id, content: r.rego })), deployEnvironmentModule(region, ACCOUNT)],
      }));
    }
    return engines.get(region);
  };
  let bad = 0;
  for (const rule of collect(filters)) {
    // meta.fixtureRegion: リージョンそのものを見るルール（「CLOUDFRONT scope は us-east-1 だけ」等）は
    // ハーネス既定のリージョンでは fail フィクスチャが鳴らない。test/rules.test.ts と同じく
    // PF_REGION より強い——そのルールはそのリージョンでしか成立しないため。
    const region = rule.fixtureRegion ?? REGION;
    const inst = engineFor(region);
    const problems: string[] = [];
    for (const kind of ['fail', 'pass'] as const) {
      const file = path.join(rule.dir, 'templates', `${kind}.template.json`);
      if (!fs.existsSync(file)) { problems.push(`no ${kind} template`); continue; }
      const ds = evaluate(inst, file, region);
      const custom = ds.filter((d) => d.source === 'CUSTOM');
      const b = blockers(ds);
      // supersededBy のルールは fail をエンジンが覆っていて正しい（その精査は jest の重複ガード）
      const covered = kind === 'fail' && rule.supersededBy
        && isSuperseded(rule as unknown as BundledRuleData, VERSION)
        && uncoveredFindings(custom.filter((d) => d.ruleId === rule.id), ds).length === 0;
      if (b.length > 0 && !covered) problems.push(`${kind}: engine ${b.map((d) => `${d.ruleId}/${d.severity}`).join(' ')}`);
      if (kind === 'fail' && !custom.some((d) => d.ruleId === rule.id)) problems.push('fail: own rule silent');
      if (kind === 'pass' && custom.length > 0) problems.push(`pass: ${[...new Set(custom.map((d) => d.ruleId))].join(' ')} fired`);
    }
    // meta.regressions: 報告された誤検知の形で自分のルールが鳴らないこと（test/rule-table.ts と同じ判定）
    for (const reg of readRegressions(rule.dir)) {
      const ds = evaluate(engineFor(reg.region ?? region), path.join(rule.dir, 'templates', regressionFile(reg.issue)), reg.region ?? region);
      if (ds.some((d) => d.source === 'CUSTOM' && d.ruleId === rule.id)) problems.push(`regression #${reg.issue}: own rule fired`);
    }
    const note = rule.fixtureRegion ? `  (fixtureRegion ${rule.fixtureRegion})` : '';
    if (problems.length > 0) { bad++; console.log(`NG  ${rule.id}${note}  ${problems.join('; ')}`); } else console.log(`ok  ${rule.id}${note}`);
  }
  console.log(`-- ${collect(filters).length} rules checked (${all.length} loaded), ${bad} NG, region ${REGION}`);
  return bad === 0 ? 0 : 1;
}

const [mode, ...rest] = process.argv.slice(2);
if (mode === 'guard') {
  process.exitCode = guard(rest.length > 0 ? rest : ['.']);
} else if (mode === 'check') {
  process.exitCode = check(rest);
} else {
  console.error('usage: rule-check.ts guard <template.json|dir>... | rule-check.ts check [rule-id|service]...');
  process.exitCode = 2;
}
