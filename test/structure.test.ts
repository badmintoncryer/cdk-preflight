/**
 * リポジトリ構造の lint テスト。
 * rules/ ディレクトリの完全性と、レンダラがルールを取りこぼさないことを担保する。
 *
 * 生成物の「鮮度」はここでは検査しない。src/rules.generated.ts は gitignore 済みで preCompile が
 * 毎回書き直すため、docs/rules.md と README は `bundle-docs`（release の self mutation）だけが書くため、
 * どちらもコミット内容とレンダリング結果がずれる経路が無い。
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as YAML from 'yaml';
import { OMISSION_SHARD_SERVICES } from './omission-table';
import { boundaryProblem, crossFieldProblem, collectLibs, collectRules, defaultsProblems, DEFAULTS_MODULE, docOnlyProblem, evidenceProblem, EXPECT_REQUIRED_FROM, expectProblem, headerProblem, nameCollisions, readBundle, readDefaults, regressionProblem, variantProblem, monthlySkipProblem, renderDocs, renderGenerated, renderSupported, severityProblem, supersededProblem, topLevelNames, uncoveredFindings } from '../scripts/bundle-rules';
import { confidenceProblems, listRegistryProblems, literalLists, readLists, violationBlocks } from '../scripts/confidence';
import { lintProblems, lintRego, lintRules } from '../scripts/lint-rules';
import { readOmissionBaseline } from '../scripts/omission-sweep';
import { BUNDLED_LIBS, BUNDLED_RULES } from '../src/rules.generated';

const root = path.join(__dirname, '..');

test('rules/ passes all structural validations', () => {
  // collectRules は不足ファイル・メタ不整合・ID 不一致で throw する
  const rules = collectRules(root);
  expect(rules.length).toBeGreaterThanOrEqual(9);
});

test('rule ids are unique', () => {
  const ids = collectRules(root).map((r) => r.id);
  expect(new Set(ids).size).toBe(ids.length);
});

/**
 * 「生成物が最新か」の 3 本が偶然守っていた唯一の実害は、レンダラがルールを黙って落とすこと。
 * それを直接書く。3 つのレンダラは別々の絞り込みを通るので、3 つとも見る。
 */
test('the renderers drop no rule', () => {
  const rules = collectRules(root);
  const generated = renderGenerated(rules, collectLibs(root));
  const docs = renderDocs(rules);
  const supported = renderSupported(rules);

  for (const r of rules) {
    expect(generated).toContain(JSON.stringify(r.id));
    expect(docs).toContain(r.id);
  }
  // 表の行は 5 列のまま。タイトルの `|`（`<header|querystring|path>` など）が素のままだとセルが割れる
  for (const row of docs.split('\n').filter((l) => l.startsWith('| `'))) {
    expect(row.replace(/\\\|/g, '').split('|')).toHaveLength(7);
  }
  // README のリソース表は ID ではなく型ごとの本数で書かれる。短縮名はサービスをまたいで重複する
  // （ApiGateway と AppSync の両方に ApiKey がある）ので、名前ではなく本数の総和で見る。
  const tallied = [...supported.matchAll(/\((\d+)\)/g)].reduce((n, m) => n + Number(m[1]), 0);
  expect(tallied).toBe(rules.reduce((n, r) => n + r.resourceTypes.length, 0));
});

/**
 * ルールを別のリポジトリへ移しても、利用者に届く中身が変わらないこと。束を経由して作ったものが、
 * rules/ から直接作ったものと 1 文字も違わないことを見る。
 */
test('a rule bundle renders exactly what rules/ renders', () => {
  const rules = collectRules(root);
  const libs = collectLibs(root);
  const foreign = { ...rules[0], id: 'other-example', service: 'other', resourceTypes: ['other_type'] };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cdk-preflight-bundle-'));
  const file = path.join(dir, 'rules.json');
  try {
    fs.writeFileSync(file, JSON.stringify({ schemaVersion: 1, version: '0.0.0', libs, rules: [...rules, foreign] }));
    const b = readBundle(file);
    // 3MB の文字列の差分を jest に作らせないよう、比べた結果だけを見る
    expect(renderGenerated(b.rules, b.libs) === renderGenerated(rules, libs)).toBe(true);
    expect(renderDocs(b.rules) === renderDocs(rules)).toBe(true);

    fs.writeFileSync(file, JSON.stringify({ schemaVersion: 2, version: '0.0.0', libs, rules }));
    expect(() => readBundle(file)).toThrow(/schemaVersion 2 is not supported/);
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});

// ルール表は test/rules.shard*.test.ts に分割して jest の並列に乗せている。シャードを
// 足し引きしたときに 0..N-1 が揃わないと、そのぶんのルールが黙って誰にも検査されなくなる。
test('the rule-table shards cover every rule exactly once', () => {
  const dir = path.join(root, 'test');
  const calls = fs.readdirSync(dir)
    .filter((f) => /^rules\.shard\d+\.test\.ts$/.test(f))
    .map((f) => fs.readFileSync(path.join(dir, f), 'utf8').match(/describeRuleTable\((\d+), (\d+)\)/))
    .map((m) => [Number(m![1]), Number(m![2])] as const);
  expect(calls.length).toBeGreaterThan(0);
  const total = calls[0][1];
  expect(calls.map((c) => c[1])).toEqual(calls.map(() => total));
  expect(calls.map((c) => c[0]).sort((a, b) => a - b)).toEqual([...Array(total).keys()]);
});

// omission ラチェットは test/omission.shard*.test.ts にサービス単位で分割し、CI の専用ジョブが
// matrix で回す（build の jest からは除外）。分割が漏れると、そのサービス分の主張は誰にも
// 検査されなくなるので、被覆の完全性と CI 側のシャード数をここで機械的に担保する。
test('the omission shards cover every service exactly once, and CI runs every shard', () => {
  const dir = path.join(root, 'test');
  const calls = fs.readdirSync(dir)
    .filter((f) => /^omission\.shard\d+\.test\.ts$/.test(f))
    .map((f) => fs.readFileSync(path.join(dir, f), 'utf8').match(/describeOmissionShard\((\d+)\)/))
    .map((m) => Number(m![1]));
  expect(calls.sort((a, b) => a - b)).toEqual(OMISSION_SHARD_SERVICES.map((_, i) => i));
  // 全サービスがちょうど 1 回ずつ（ソートして比べれば重複も漏れも落ちる）
  const services = [...new Set(BUNDLED_RULES.map((r) => r.service))].sort();
  expect(OMISSION_SHARD_SERVICES.flat().sort()).toEqual(services);
  // ベースラインが実在しないルールを指していると、どのシャードの範囲にも入らず陳腐化を検出できない
  const ruleIds = new Set(BUNDLED_RULES.map((r) => r.id));
  for (const line of readOmissionBaseline()) expect(ruleIds.has(line.split(' ')[0])).toBe(true);
  // CI の matrix がシャードを取りこぼすと「回っていないのに緑」になる
  const workflow = YAML.parse(fs.readFileSync(path.join(root, '.github', 'workflows', 'build.yml'), 'utf8'));
  const shards = workflow.jobs.omission.strategy.matrix.include.map((i: any) => i.shard);
  expect(shards).toEqual(OMISSION_SHARD_SERVICES.map((_, i) => i + 1));
});

test('every bundled rule declares the package cdk_preflight and rego.v1', () => {
  for (const r of BUNDLED_RULES) {
    expect(r.rego).toContain('package cdk_preflight');
    expect(r.rego).toContain('import rego.v1');
  }
});

/**
 * enforce は service 単位にモジュールを結合するとき package / import 行を落とすので、
 * それ以外のヘッダを書いたルールは黙って import 無しで結合されてしまう。
 */
test('a rule may not carry any header other than package cdk_preflight + import rego.v1', () => {
  expect(headerProblem('package cdk_preflight\n\nimport rego.v1\n')).toBeUndefined();
  expect(headerProblem('package other\n\nimport rego.v1\n')).toMatch(/package cdk_preflight/);
  expect(headerProblem('package cdk_preflight\n')).toMatch(/import rego.v1/);
  expect(headerProblem('package cdk_preflight\n\nimport rego.v1\nimport data.foo\n')).toMatch(/no other import/);
  // 実データ側: collectRules / collectLibs が全モジュールを通している
  for (const m of [...BUNDLED_RULES, ...BUNDLED_LIBS]) expect(headerProblem(m.rego)).toBeUndefined();
});

test('top-level names are collected, and `violation` is not one of them', () => {
  const rego = [
    'package cdk_preflight',
    '',
    'import rego.v1',
    '',
    'default _pf_x_flag := false',
    '_pf_x_set := {"a"}',
    '_pf_x_fn(v) := v if is_string(v)',
    '_pf_x_pred if { true }',
    'violation contains 1 if { true }',
    '\t_pf_x_indented := 1',
  ].join('\n');
  expect([...topLevelNames(rego)].sort()).toEqual(['_pf_x_flag', '_pf_x_fn', '_pf_x_pred', '_pf_x_set']);
});

/**
 * 全ルールが同じ package なので、別モジュールに書いた同名ヘルパーは増分定義として
 * 黙って合流する（結合の有無に関わらず）。共有したい定義は rules/_lib/ に置く。
 */
test('no two rules define the same top-level name', () => {
  expect(nameCollisions([
    { name: 'pf-a', rego: '_pf_shared := 1\n' },
    { name: 'pf-b', rego: '_pf_shared := 2\n' },
  ])).toEqual([expect.stringContaining('_pf_shared is defined by pf-a and pf-b')]);
  // 同じモジュール内の増分定義（同名を複数回書く書き方）は正常
  expect(nameCollisions([{ name: 'pf-a', rego: '_pf_j(v) := v if is_object(v)\n_pf_j(v) := {} if is_string(v)\n' }])).toEqual([]);

  expect(nameCollisions([
    ...collectRules(root).map((r) => ({ name: r.id, rego: r.rego })),
    ...collectLibs(root).map((l) => ({ name: l.name, rego: l.rego })),
  ])).toEqual([]);
});

test('shared lib modules are helper-only and use the _pf_ prefix convention', () => {
  for (const l of BUNDLED_LIBS) {
    expect(l.rego).toContain('package cdk_preflight');
    expect(l.rego).not.toContain('violation contains');
    // every top-level rule/function in a lib starts with _pf_<lib>_
    for (const m of l.rego.matchAll(/^([A-Za-z_][A-Za-z0-9_]*)\s*(\(|:=|contains)/gm)) {
      expect(m[1]).toMatch(/^_pf_/);
    }
  }
});

test('repro evidence is required, and real-deploy must quote a bench run', () => {
  // 実データ側: collectRules が全ルールを通す = 227 件すべて要件を満たしている
  expect(evidenceProblem({ method: 'doc-only', evidence: 'schema says so' })).toBeUndefined();
  expect(evidenceProblem({ method: 'research-case', evidence: 'issue #123, 2026-09-03' })).toBeUndefined();
  expect(evidenceProblem({ method: 'real-deploy', evidence: '' })).toMatch(/required/);
  expect(evidenceProblem({ method: 'doc-only' })).toMatch(/required/);
  // 実機を回さずに real-deploy を自称するケースを弾く
  // #440: mx / cn / eusc / us-gov のリージョンで回した bench 行も通す
  for (const region of ['mx-central-1', 'cn-north-1', 'eusc-de-east-1', 'us-gov-west-1']) {
    expect(evidenceProblem({ method: 'real-deploy', evidence: `bench 2026-11-28 ${region}: ROLLBACK_COMPLETE` })).toBeUndefined();
  }
  expect(evidenceProblem({ method: 'real-deploy', evidence: 'verified locally' })).toMatch(/bench run/);
  expect(evidenceProblem({ method: 'real-deploy', evidence: 'bench 2026-09-03: rolled back' })).toMatch(/bench run/);
  expect(
    evidenceProblem({
      method: 'real-deploy',
      evidence: 'bench 2026-09-03 ap-northeast-1: TTL 7200 -> CREATE_FAILED ROLLBACK_COMPLETE',
    }),
  ).toBeUndefined();
});

test('repro.expect is one sed-readable line quoted from the evidence, and new real-deploy rules need it', () => {
  const evidence = 'bench 2026-09-27 us-east-1: a 1025-byte Export -> "Cannot export output A with length 1025. Max length of 1024 exceeded."';
  const repro = (expect?: string) => ({ method: 'real-deploy', evidence, expect });
  const raw = (line: string) => `repro:\n  method: real-deploy\n  evidence: "..."\n  ${line}\n`;
  expect(expectProblem(repro('Max length of 1024 exceeded'), '2026-09-27', raw('expect: "Max length of 1024 exceeded"'))).toBeUndefined();
  // 実機で見た文面でなければならない。書き手の言い換えは毎月一致せず INCONCLUSIVE になるだけ
  expect(expectProblem(repro('Export value is too long'), '2026-09-27', raw('expect: "Export value is too long"'))).toMatch(/verbatim/);
  // bench/verify-rule.sh の sed が読めない書き方: シングルクォート、中の "、折り返し
  expect(expectProblem(repro('Max length of 1024 exceeded'), '2026-09-27', raw("expect: 'Max length of 1024 exceeded'"))).toMatch(/one line/);
  expect(expectProblem(repro('length 1025. "Max'), '2026-09-27', raw('expect: "length 1025. \\"Max"'))).toMatch(/one line/);
  expect(expectProblem(repro('Max length of 1024 exceeded'), '2026-09-27', raw('expect: "Max length of\n    1024 exceeded"'))).toMatch(/one line/);
  // 空や短すぎる断片はどんな失敗にも一致する
  expect(expectProblem(repro(''), '2026-09-27', raw('expect: ""'))).toMatch(/too short/);
  // 必須になるのは切り替え日以降に足した real-deploy だけ
  expect(expectProblem(repro(), EXPECT_REQUIRED_FROM, raw(''))).toMatch(/required/);
  expect(expectProblem(repro(), '2026-09-26', raw(''))).toBeUndefined();
  // addedOn が無いと '' として締め切りより前に並び、要求を素通りしていた
  expect(expectProblem(repro(), undefined, raw(''))).toMatch(/addedOn/);
  expect(expectProblem({ method: 'doc-only', evidence: 'schema says so' }, EXPECT_REQUIRED_FROM, raw(''))).toBeUndefined();
});

/**
 * 1 つの rule body に裸の `some x` が 2 つ以上あると、エンジンは 2 つ目の局所変数を
 * 外側の反復ごとに定義し直そうとして "duplicated definition of local variable" で落ちる。
 * 落ちるのはそのルールだけではなくカスタムパッケージ全体なので、テンプレート次第で
 * 全ルールが黙って無効になる（issue #150）。2 つ目以降は `some k, v in coll` で書く。
 */
function bareSomeOffenders(name: string, rego: string): string[] {
  const offenders: string[] = [];
  let body: string[] | undefined;
  for (const line of rego.split('\n')) {
    if (body === undefined) {
      if (/\{\s*$/.test(line)) body = [];
      continue;
    }
    if (line === '}') {
      // `some i, j` も数える。`some i, j` と `some k` の組み合わせでも同じくパックごと落ちる
      const bare = body.filter((l) => /^\s*some\s+[A-Za-z_]\w*(\s*,\s*[A-Za-z_]\w*)*\s*(#.*)?$/.test(l));
      if (bare.length >= 2) offenders.push(`${name}: ${bare.map((l) => l.trim()).join(' + ')}`);
      body = undefined;
      continue;
    }
    body.push(line);
  }
  return offenders;
}

test('no rego body declares two bare `some` variables', () => {
  // 検出器そのものが空振りしていないことの確認
  expect(bareSomeOffenders('probe', 'violation contains 1 if {\n\tsome a\n\tsome b\n}\n')).toHaveLength(1);
  // 多変数の `some i, j` も同じ穴を開ける（実測: `some i, j` + `some k` でパックごと落ちる）
  expect(bareSomeOffenders('probe', 'violation contains 1 if {\n\tsome i, j\n\tsome k\n}\n')).toHaveLength(1);
  expect(bareSomeOffenders('probe', 'violation contains 1 if {\n    some i # first\n    some j, k\n}\n')).toHaveLength(1);
  expect(bareSomeOffenders('probe', 'violation contains 1 if {\n\tsome i, j\n}\n')).toHaveLength(0);

  const modules = [
    ...BUNDLED_RULES.map((r) => ({ name: r.id, rego: r.rego })),
    ...BUNDLED_LIBS.map((l) => ({ name: l.name, rego: l.rego })),
  ];
  expect(modules.flatMap((m) => bareSomeOffenders(m.name, m.rego))).toEqual([]);
});

test('meta.severity has to match the severity the rego actually emits', () => {
  const rego = (sev: string) => `violation contains make_diag_full("pf-x", "${sev}", name,\n\t"Properties.A", "m", "f", "u") if { true }`;
  expect(severityProblem('pf-x', 'ERROR', rego('ERROR'))).toBeUndefined();
  expect(severityProblem('pf-x', 'WARN', rego('WARN'))).toBeUndefined();
  // 実行時の severity は rego 側にあるので、meta だけ書き換えても効かない
  expect(severityProblem('pf-x', 'WARN', rego('ERROR'))).toMatch(/emits ERROR but meta.severity is WARN/);
  // ブロックごとに違ってよいが、meta は最も重いもの（synth を止めうるか）を名乗る
  expect(severityProblem('pf-x', 'WARN', `${rego('WARN')}\n${rego('ERROR')}`)).toMatch(/emits ERROR/);
  expect(severityProblem('pf-x', 'ERROR', `${rego('WARN')}\n${rego('ERROR')}`)).toBeUndefined();
  expect(severityProblem('pf-x', 'ERROR', rego('WARN'))).toMatch(/emits WARN but meta.severity is ERROR/);
  // 別ルールの id を持つ呼び出しは見ない（_lib のヘルパー等を巻き込まないため）
  expect(severityProblem('pf-x', 'WARN', `${rego('WARN')}\n${rego('ERROR').replace('pf-x', 'pf-y')}`)).toBeUndefined();
  expect(severityProblem('pf-x', 'ERROR', 'violation contains 1 if { true }')).toMatch(/must emit its own rule id/);
});

test('doc-only rules are warnings: they must not fail synth', () => {
  expect(docOnlyProblem({ method: 'doc-only' }, 'WARN')).toBeUndefined();
  expect(docOnlyProblem({ method: 'doc-only' }, 'ERROR')).toMatch(/requires severity WARN/);
  // 実機・研究ケースの証拠があるものは ERROR のままでよい
  expect(docOnlyProblem({ method: 'real-deploy' }, 'ERROR')).toBeUndefined();
  expect(docOnlyProblem({ method: 'research-case' }, 'ERROR')).toBeUndefined();
});

test('supersededBy and upstream: retired go together, with versions and engine rule ids', () => {
  const s = { engine: '1.8.0-beta', cdk: '2.268.0', engineRules: ['E3510'] };
  expect(supersededProblem('retired', s)).toBeUndefined();
  expect(supersededProblem('none', undefined)).toBeUndefined();
  expect(supersededProblem('none', s)).toMatch(/requires upstream: retired/);
  expect(supersededProblem('retired', undefined)).toMatch(/requires meta.supersededBy/);
  expect(supersededProblem('retired', { ...s, engine: '1.8' })).toMatch(/engine must be a version/);
  expect(supersededProblem('retired', { ...s, cdk: 'latest' })).toMatch(/cdk must be a version/);
  expect(supersededProblem('retired', { ...s, engineRules: [] })).toMatch(/engineRules/);
});

test('meta.monthlySkip is one sed-readable line that names its issue', () => {
  expect(monthlySkipProblem(undefined, '')).toBeUndefined();
  const ok = 'no Lambda tenancy in the monthly account (#429)';
  expect(monthlySkipProblem(ok, `monthlySkip: "${ok}"\n`)).toBeUndefined();
  expect(monthlySkipProblem('no Lambda tenancy', 'monthlySkip: "no Lambda tenancy"\n')).toMatch(/#<n>/);
  expect(monthlySkipProblem(ok, `monthlySkip: ${ok}\n`)).toMatch(/one line/);
});

test('templates/fail.<name>.template.json and meta.repro.expect-<name> match one to one', () => {
  const base = ['fail.template.json', 'pass.template.json'];
  const ev = 'bench 2026-12-05 us-east-1: Aurora PostgreSQL max 384 ACUs';
  const raw = (ex: string) => `repro:\n  method: real-deploy\n  evidence: "${ev}"\n  expect-pg: "${ex}"\n`;
  const rd = (extra: Record<string, unknown> = {}) => ({ method: 'real-deploy', evidence: ev, ...extra });
  expect(variantProblem(rd(), base, '')).toBeUndefined();
  expect(variantProblem(rd({ 'expect-pg': 'max 384 ACUs' }), [...base, 'fail.pg.template.json'], raw('max 384 ACUs'))).toBeUndefined();
  // a branch template with nothing to match its rejection against
  expect(variantProblem(rd(), [...base, 'fail.pg.template.json'], '')).toMatch(/needs meta.repro.expect-pg/);
  // an expect for a template that is not there
  expect(variantProblem(rd({ 'expect-pg': 'max 384 ACUs' }), base, raw('max 384 ACUs'))).toMatch(/has no templates\/fail.pg/);
  // the fragment must be what was observed
  expect(variantProblem(rd({ 'expect-pg': 'max 512 ACUs' }), [...base, 'fail.pg.template.json'], raw('max 512 ACUs'))).toMatch(/verbatim/);
  // names that would never be picked up, or read as pass.<issue>
  expect(variantProblem(rd(), [...base, 'fail.461.template.json'], '')).toMatch(/is named fail.<name>/);
  expect(variantProblem(rd(), [...base, 'fail.Pg.template.json'], '')).toMatch(/is named fail.<name>/);
  // doc-only rules may carry branch templates without expects (nothing deploys them)
  expect(variantProblem({ method: 'doc-only', evidence: 'x' }, [...base, 'fail.pg.template.json'], '')).toBeUndefined();
});

test('meta.regressions and templates/pass.<issue>.template.json match one to one', () => {
  const base = ['fail.template.json', 'pass.template.json'];
  expect(regressionProblem(undefined, base)).toBeUndefined();
  expect(regressionProblem([{ issue: 392 }], [...base, 'pass.392.template.json'])).toBeUndefined();
  expect(regressionProblem([{ issue: 395, region: 'ap-northeast-1' }], [...base, 'pass.395.template.json'])).toBeUndefined();
  // a file nobody declared would never be tested
  expect(regressionProblem(undefined, [...base, 'pass.392.template.json'])).toMatch(/not declared/);
  expect(regressionProblem([{ issue: 392 }], [...base, 'pass.392.template.json', 'pass.393.template.json'])).toMatch(/pass.393.template.json is not declared/);
  expect(regressionProblem([{ issue: 392 }], base)).toMatch(/missing/);
  expect(regressionProblem([], base)).toMatch(/non-empty list/);
  expect(regressionProblem([392], [...base, 'pass.392.template.json'])).toMatch(/entries must be/);
  expect(regressionProblem([{ issue: '392' }], [...base, 'pass.392.template.json'])).toMatch(/issue number/);
  expect(regressionProblem([{ issue: 392, region: 'tokyo' }], [...base, 'pass.392.template.json'])).toMatch(/Region id/);
  expect(regressionProblem([{ issue: 392, note: 'x' }], [...base, 'pass.392.template.json'])).toMatch(/unknown key note/);
  expect(regressionProblem([{ issue: 392 }, { issue: 392 }], [...base, 'pass.392.template.json'])).toMatch(/twice/);
});

test('a rule counts as covered only where the engine blocks the same property', () => {
  const own = (logicalId: string, propertyPath: string) =>
    ({ ruleId: 'pf-x', severity: 'ERROR', source: 'CUSTOM', propertyPath, entity: { logicalId } });
  const eng = (logicalId: string, propertyPath: string, severity = 'ERROR') =>
    ({ ruleId: 'E1', severity, source: 'CFN_LINT', propertyPath, entity: { logicalId } });
  const mine = [own('SG', 'Properties.Ingress.0.FromPort'), own('Order', 'Properties.FromPort')];
  // pf-ec2-sg-port-range の実例: エンジンは 1 ケースしか止めていない
  expect(uncoveredFindings(mine, [eng('Order', 'Properties.FromPort')]).map((d) => d.entity.logicalId)).toEqual(['SG']);
  // 祖先・子孫のパスは同じ指摘として数える
  expect(uncoveredFindings(mine, [eng('SG', 'Properties.Ingress.0'), eng('Order', 'Properties.FromPort')])).toEqual([]);
  // 名前が前方一致するだけの別プロパティ、WARN、別リソースは覆わない
  expect(uncoveredFindings([own('Order', 'Properties.FromPort')], [eng('Order', 'Properties.FromPortX')])).toHaveLength(1);
  expect(uncoveredFindings([own('Order', 'Properties.FromPort')], [eng('Order', 'Properties.FromPort', 'WARN')])).toHaveLength(1);
  expect(uncoveredFindings([own('Order', 'Properties.FromPort')], [eng('SG', 'Properties.FromPort')])).toHaveLength(1);
});

test('every doc-only rule ships as a warning', () => {
  const docOnly = collectRules(root).filter((r) => r.severity !== 'ERROR');
  expect(docOnly.length).toBeGreaterThan(0);
  for (const r of docOnly) expect(r.severity).toBe('WARN');
});

/**
 * AGENTS.md 原則 2 の「両方のフィクスチャが境界に乗る」を機械で見る。検出はヒューリスティック
 * （rego のしきい値とテンプレートに現れる量の突き合わせ）なので、意味を持たないルールは
 * rules/_boundary-exceptions.txt に理由付きで逃がす。例外ファイルは残作業リストも兼ねていて、
 * 直ったのに行が残っているとテストが落ちる——緩いまま寝かせる余地も、直したのに記録が
 * 古いままになる余地も残さない。
 */
function boundaryExceptions(): Map<string, string> {
  const raw = fs.readFileSync(path.join(root, 'rules', '_boundary-exceptions.txt'), 'utf8');
  const out = new Map<string, string>();
  for (const line of raw.split('\n')) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const [id, ...reason] = t.split(/\s\s+/);
    out.set(id, reason.join(' '));
  }
  return out;
}

const fixture = (value: string) => JSON.stringify({ Resources: { X: { Type: 'AWS::X::Y', Properties: { V: value } } } });

test('boundaryProblem pins both the constant and the operator', () => {
  const rego = 'violation contains 1 if {\n\tcount(v) < 20\n}\n';
  expect(boundaryProblem(rego, fixture('x'.repeat(19)), fixture('x'.repeat(20)))).toBeUndefined();
  expect(boundaryProblem(rego, fixture('short'), fixture('x'.repeat(20)))).toMatch(/fail template has no 19/);
  expect(boundaryProblem(rego, fixture('x'.repeat(19)), fixture('x'.repeat(26)))).toMatch(/pass template has no 20/);
  // 数値のしきい値はテンプレートを生で走査するので、文字列に包まれた数も拾う。左辺が
  // to_number(...) や abs(...) でもしきい値として見える——ここを count(...) だけに絞って
  // いたときは、しきい値が 1 つも検出されないので緩いペアが黙って通っていた。
  const numeric = 'violation contains 1 if {\n\tto_number(v) > 300\n}\n';
  expect(boundaryProblem(numeric, fixture('301'), fixture('300'))).toBeUndefined();
  expect(boundaryProblem(numeric, fixture('9999'), fixture('300'))).toMatch(/fail template has no 301/);
  expect(boundaryProblem(numeric, fixture('301'), fixture('5'))).toMatch(/pass template has no 300/);
  const wrapped = 'violation contains 1 if {\n\tabs(n) > 90\n}\n';
  expect(boundaryProblem(wrapped, fixture('95'), fixture('45'))).toMatch(/fail template has no 91/);
  // 存在チェック（0/1）と小数のしきい値には隣の値が定義できないので見ない
  expect(boundaryProblem('violation contains 1 if {\n\tcount(v) > 0\n}\n', fixture('a'), fixture('a'))).toBeUndefined();
  expect(boundaryProblem('violation contains 1 if {\n\tw > 0.15\n}\n', fixture('a'), fixture('a'))).toBeUndefined();
  // しきい値を持たないルールは対象外
  expect(boundaryProblem('violation contains 1 if {\n\tnot p.Enabled\n}\n', fixture('a'), fixture('a'))).toBeUndefined();
});

test('boundaryProblem follows the assignment to see what was counted', () => {
  const list = (n: number) => JSON.stringify({ Resources: { X: { Type: 'AWS::X::Y', Properties: { V: Array.from({ length: n }, (_, i) => `i${i}`) } } } });
  // `n := count(items)` と置いてから `n > 50` と書く形。数えたのは配列なので要素数と突き合わせる
  const counted = 'violation contains 1 if {\n\titems := flatten_list(name, "Properties.V")\n\tn := count(items)\n\tn > 50\n}\n';
  expect(boundaryProblem(counted, list(51), list(50))).toBeUndefined();
  expect(boundaryProblem(counted, list(60), list(50))).toMatch(/fail template has no 51/);
  // 同じ 51 でも、数えたのが文字列なら要素数ではなく長さを見る
  const len = 'violation contains 1 if {\n\tv := resolve(name, "Properties.V")\n\tcount(v) > 50\n}\n';
  expect(boundaryProblem(len, list(51), list(50))).toMatch(/fail template has no 51/);
  expect(boundaryProblem(len, fixture('x'.repeat(51)), fixture('x'.repeat(50)))).toBeUndefined();
  // ARN を割った断片数のガードは順序のある制約ではないので見ない
  const shape = 'violation contains 1 if {\n\tparts := split(arn, ":")\n\tcount(parts) >= 6\n}\n';
  expect(boundaryProblem(shape, fixture('a'), fixture('a'))).toBeUndefined();
});

test('boundaryProblem follows a helper call to what it counts', () => {
  const list = (n: number) => JSON.stringify({ Resources: { X: { Type: 'AWS::X::Y', Properties: { V: Array.from({ length: n }, (_, i) => `i${i}`) } } } });
  // `n := _pf_x_n(g)` のように、数えているのがヘルパー越しのこともある。定義まで辿らないと
  // 数値プールと突き合わせてしまい、境界に乗っているペアを誤検出する
  const helper = '_pf_x_n(g) := count([1 |\n\tsome it in flatten_list(g, "Properties.V")\n])\n\nviolation contains 1 if {\n\tn := _pf_x_n(name)\n\tn > 50\n}\n';
  expect(boundaryProblem(helper, list(51), list(50))).toBeUndefined();
  expect(boundaryProblem(helper, list(60), list(50))).toMatch(/fail template has no 51/);
});

test('boundaryProblem reads a threshold kept in a named constant or a table', () => {
  // `size > _pf_x_max` の右辺は数字ではないが、しきい値であることに変わりはない。リテラルしか
  // 見ていなかったときは閾値ゼロ件と判断され、境界から外れたペアが黙って通っていた（#362）
  const top = '_pf_x_max := 16384\n\nviolation contains 1 if {\n\tsize := to_number(resolve(name, "Properties.V"))\n\tsize > _pf_x_max\n}\n';
  expect(boundaryProblem(top, fixture('16385'), fixture('16384'))).toBeUndefined();
  expect(boundaryProblem(top, fixture('20000'), fixture('16384'))).toMatch(/fail template has no 16385/);
  const local = 'violation contains 1 if {\n\tu := resolve(name, "Properties.V")\n\tmx := 64\n\tcount(u) >= mx\n}\n';
  expect(boundaryProblem(local, fixture('x'.repeat(64)), fixture('x'.repeat(63)))).toBeUndefined();
  expect(boundaryProblem(local, fixture('x'.repeat(70)), fixture('x'.repeat(63)))).toMatch(/fail template has no 64/);
  // テーブル引きは、フィクスチャに現れるキーの値をしきい値にする
  const fx = (t: string, n: number) => JSON.stringify({ Resources: { X: { Type: 'AWS::X::Y', Properties: { T: t, N: n } } } });
  const table = (lookup: string) => `_pf_x_tbl := {\n\t"io1": 4,\n\t"st1": 125,\n}\n\nviolation contains 1 if {\n\tt := resolve(name, "Properties.T")\n\tmn := ${lookup}\n\tn := _pf_num(name, "Properties.N")\n\tn < mn\n}\n`;
  for (const lookup of ['_pf_x_tbl[t]', 'object.get(_pf_x_tbl, t, null)']) {
    expect(boundaryProblem(table(lookup), fx('st1', 124), fx('st1', 125))).toBeUndefined();
    expect(boundaryProblem(table(lookup), fx('st1', 1), fx('st1', 125))).toMatch(/fail template has no 124/);
    expect(boundaryProblem(table(lookup), fx('st1', 124), fx('st1', 500))).toMatch(/pass template has no 125/);
    // どのキーも使っていなければ判断できないので、黙らずに例外リストへの記載を求める
    expect(boundaryProblem(table(lookup), fx('gp3', 1), fx('gp3', 1))).toMatch(/no key of _pf_x_tbl/);
  }
  // 数値に解けない名前（別プロパティの値）は crossFieldProblem の担当なので見ない
  expect(boundaryProblem('violation contains 1 if {\n\tmn := resolve(name, "Properties.Min")\n\tn < mn\n}\n', fixture('a'), fixture('a'))).toBeUndefined();
});

test('boundaryProblem believes the type guard the rego writes', () => {
  // resolve() は文字列もマップも返す。`is_object(ev)` と書いてあるなら数えているのは
  // マップの要素数で、文字列長のプールと突き合わせてはいけない
  const rego = [
    'violation contains 1 if {',
    '\tev := resolve(name, "Properties.EnvironmentVariables")',
    '\tis_object(ev)',
    '\tcount(ev) > 2',
    '}',
    '',
  ].join('\n');
  const map = (n: number) => JSON.stringify({
    Resources: { R: { Type: 'A::B::C', Properties: { EnvironmentVariables: Object.fromEntries([...Array(n)].map((_, i) => [`K${i}`, 'v'])) } } },
  });
  expect(boundaryProblem(rego, map(3), map(2))).toBeUndefined();
  expect(boundaryProblem(rego, map(9), map(2))).toMatch(/fail template has no 3/);
});

test('boundaryProblem ignores comparisons written in comments', () => {
  // 「x <= 23 と width <= 24 だけを主張する」のような覚書はロジックではない。拾うと
  // ルールに無いしきい値を要求する。文字列の中の `#`（URL のフラグメント）は巻き込まない
  const rego = [
    '# Only the two benched maxima are claimed (x <= 23, width <= 24).',
    '_pf_x_max := {"x": 23}',
    '',
    'violation contains make_diag_full("x", "ERROR", name, "p", "m", "f",',
    '\t"https://example.com/doc.html#Percentiles") if {',
    '\tv := to_number(resolve(name, "Properties.V"))',
    '\tv > 100',
    '}',
    '',
  ].join('\n');
  const fx = (v: number) => JSON.stringify({ Resources: { R: { Type: 'A::B::C', Properties: { V: v } } } });
  expect(boundaryProblem(rego, fx(101), fx(100))).toBeUndefined();
  expect(boundaryProblem(rego, fx(200), fx(100))).toMatch(/fail template has no 101/);
});

test('boundaryProblem ignores comparisons written in the diagnostic text', () => {
  // 修正案の文面に書いた `>= 31` はロジックではない。拾うとルールに存在しない
  // しきい値を要求してしまう
  const rego = [
    'violation contains make_diag_full("x", "ERROR", name, "p",',
    '\t"retention is below 31 days",',
    '\t"Set PerformanceInsightsRetentionPeriod >= 31",',
    '\t"https://example.com") if {',
    '\tn := to_number(resolve(name, "Properties.R"))',
    '\tn < 31',
    '}',
    '',
  ].join('\n');
  const fx = (n: number) => JSON.stringify({ Resources: { X: { Type: 'AWS::X::Y', Properties: { R: n } } } });
  expect(boundaryProblem(rego, fx(30), fx(31))).toBeUndefined();
  expect(boundaryProblem(rego, fx(5), fx(31))).toMatch(/fail template has no 30/);
});

test('boundaryProblem flips a comparison the rule reads through not', () => {
  // `_ok(v) if n <= 100` を `not _ok(...)` で使うと、書かれている比較は守れている向き。
  // 裏返さずに読むと fail に 100、pass に 101 を要求してしまう（境界の反対側）
  const rego = [
    '_pf_ok(v) if {',
    '\tn := to_number(v)',
    '\tn <= 100',
    '}',
    '',
    'violation contains 1 if {',
    '\tv := resolve(name, "Properties.R")',
    '\tnot _pf_ok(v)',
    '}',
    '',
  ].join('\n');
  const fx = (n: number) => JSON.stringify({ Resources: { X: { Type: 'AWS::X::Y', Properties: { R: n } } } });
  expect(boundaryProblem(rego, fx(101), fx(100))).toBeUndefined();
  expect(boundaryProblem(rego, fx(100), fx(101))).toMatch(/fail template has no 101/);
});

test('boundaryProblem reads an index into an object as what it holds', () => {
  const fx = (n: number) => JSON.stringify({ Resources: { X: { Type: 'AWS::X::Y', Properties: { B: { k: { Content: 'x'.repeat(n) } } } } } });
  // `b[k].Content` は配列ではなく、その中の文字列。角括弧だけで配列と読むと
  // 要素数プールと突き合わせて、境界に乗っているペアを誤検出する
  const rego = 'violation contains 1 if {\n\tc := b[k].Content\n\tcount(c) > 40\n}\n';
  expect(boundaryProblem(rego, fx(41), fx(40))).toBeUndefined();
  expect(boundaryProblem(rego, fx(60), fx(40))).toMatch(/fail template has no 41/);
});

test('boundaryProblem keeps each rule body\'s assignments to itself', () => {
  const fx = (name: string, refs: number) => JSON.stringify({
    Resources: { X: { Type: 'AWS::X::Y', Properties: { Name: name, Refs: Array.from({ length: refs }, (_, i) => `r${i}`) } } },
  });
  // 同じ `n` が、片方の本体では文字列、もう片方では数えた結果。1 つの表にまとめると
  // 後から出てきたほうで上書きされ、文字列のほうが要素数プールと突き合わされる
  const rego = [
    'violation contains 1 if {',
    '\tn := b.FieldToMatch.Name',
    '\tcount(n) > 30',
    '}',
    '',
    'violation contains 2 if {',
    '\tn := count([1 | some r in refs])',
    '\tn > 50',
    '}',
    '',
  ].join('\n');
  expect(boundaryProblem(rego, fx('a'.repeat(31), 51), fx('a'.repeat(30), 50))).toBeUndefined();
  expect(boundaryProblem(rego, fx('short', 51), fx('a'.repeat(30), 50))).toMatch(/fail template has no 31/);
  expect(boundaryProblem(rego, fx('a'.repeat(31), 51), fx('a'.repeat(30), 40))).toMatch(/pass template has no 50/);
});

test('boundaryProblem measures the string the rule sees, not the escaped JSON', () => {
  // count(v) が見るのは解けた後の文字列。生のテキストのまま数えると `\"` を含む値でずれる
  const rego = 'violation contains 1 if {\n\tsome v in vals\n\tcount(v) > 20\n}\n';
  expect(boundaryProblem(rego, fixture(`"${'x'.repeat(19)}"`), fixture(`"${'x'.repeat(18)}"`))).toBeUndefined();
});

test('boundaryProblem weighs a bare number against the property it reads', () => {
  // 素の数値比較のプールは「テンプレートに現れる数字の並び全部」なので、別の場所に同じ数が
  // あると緩いペアが黙って通る。しきい値の掛かるプロパティまで辿れたときはその値だけを見る。
  const rego = [
    'violation contains 1 if {',
    '\tn := to_number(resolve(name, "Properties.NumCacheNodes"))',
    '\tn < 2',
    '}',
    '',
  ].join('\n');
  const fx = (nodes: number, port: number) => JSON.stringify({
    Resources: { X: { Type: 'AWS::X::Y', Properties: { NumCacheNodes: nodes, Port: port } } },
  });
  expect(boundaryProblem(rego, fx(1, 6379), fx(2, 6379))).toBeUndefined();
  // 1 も 2 もテンプレートのどこかにはあるが、NumCacheNodes はどちらの端にも乗っていない
  expect(boundaryProblem(rego, fx(3, 1), fx(9, 2))).toMatch(/fail template has no 1 for `< 2`; pass template has no 2 for `< 2`/);
  // プロパティがテンプレートに無いときは従来どおり全部のプールで見る。DashboardBody のような
  // JSON 文字列の中の値はパース済みの構造には現れないので、ここを赤にすると誤検出しか増えない
  const nested = JSON.stringify({ Resources: { X: { Type: 'AWS::X::Y', Properties: { Body: '{"NumCacheNodes":1}' } } } });
  expect(boundaryProblem(rego, nested, JSON.stringify({ Resources: { X: { Type: 'AWS::X::Y', Properties: { Body: '{"NumCacheNodes":2}' } } } }))).toBeUndefined();
});

test('boundaryProblem does not read one side of an arithmetic comparison as the threshold', () => {
  // `mx - mn > 100` の左辺は 1 つの値ではない。`mn > 100` と読むと MinHealthyPercentage に
  // 101 を要求してしまう（実際に恒久例外が 1 本これで書かれていた）
  const rego = [
    'violation contains 1 if {',
    '\tmn := to_number(resolve(name, "Properties.MinHealthyPercentage"))',
    '\tmx := to_number(resolve(name, "Properties.MaxHealthyPercentage"))',
    '\tmx - mn > 100',
    '}',
    '',
  ].join('\n');
  const fx = (mn: number, mx: number) => JSON.stringify({
    Resources: { X: { Type: 'AWS::X::Y', Properties: { MinHealthyPercentage: mn, MaxHealthyPercentage: mx } } },
  });
  expect(boundaryProblem(rego, fx(0, 101), fx(0, 100))).toBeUndefined();
  expect(boundaryProblem(rego, fx(0, 500), fx(0, 5))).toBeUndefined();
});

test('crossFieldProblem pins the pair when the limit is another property', () => {
  const rego = [
    'violation contains 1 if {',
    '\tmn := to_number(resolve(name, "Properties.MinValue"))',
    '\tmx := to_number(resolve(name, "Properties.MaxValue"))',
    '\tmn > mx',
    '}',
    '',
  ].join('\n');
  const fx = (mn: number, mx: number) => JSON.stringify({ Resources: { X: { Type: 'AWS::X::Y', Properties: { MinValue: mn, MaxValue: mx } } } });
  expect(crossFieldProblem(rego, fx(2, 1), fx(1, 1))).toBeUndefined();
  expect(crossFieldProblem(rego, fx(10, 1), fx(1, 1))).toMatch(/fail template has no MinValue\/MaxValue 1 apart/);
  expect(crossFieldProblem(rego, fx(2, 1), fx(1, 10))).toMatch(/pass template has no MinValue\/MaxValue equal/);
  // 同値で既に違反する比較は fail と pass が入れ替わる
  const ge = rego.replace('mn > mx', 'mn >= mx');
  expect(crossFieldProblem(ge, fx(1, 1), fx(1, 2))).toBeUndefined();
  // 比率は「1 ずれ」では測れないので対象外
  expect(crossFieldProblem(rego.replace('mn > mx', 'mn > mx * 50'), fx(10, 1), fx(1, 10))).toBeUndefined();
  // 足し合わせた値は 1 つのプロパティではないので、代表させずに黙る
  const summed = [
    'violation contains 1 if {',
    '\tn := to_number(resolve(name, "Properties.MinValue"))',
    '\ttotal := to_number(resolve(name, "Properties.MaxValue")) + 5',
    '\tn < total',
    '}',
    '',
  ].join('\n');
  expect(crossFieldProblem(summed, fx(10, 1), fx(1, 10))).toBeUndefined();
  // 値を持たない pass はふつうにあるので判定しない
  expect(crossFieldProblem(rego, fx(2, 1), JSON.stringify({ Resources: {} }))).toBeUndefined();
});

test('every fixture pair sits on the boundary, or is listed as an exception', () => {
  const exceptions = boundaryExceptions();
  const flagged = new Map<string, string>();
  for (const r of collectRules(root)) {
    const dir = path.join(root, 'rules', r.service, r.id, 'templates');
    // 分岐ごとの fail テンプレート（fail.<name>.template.json）も実機に出るので、どれか 1 枚が境界に乗っていればよい
    const fails = ['fail.template.json', ...fs.readdirSync(dir).filter((f) => /^fail\.[a-z][a-z0-9-]*\.template\.json$/.test(f))];
    const fail = fails.length === 1 ? fs.readFileSync(path.join(dir, fails[0]), 'utf8')
      : JSON.stringify(fails.map((f) => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'))), null, 1);
    const pass = fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8');
    // しきい値がリテラルの形と、しきい値が別プロパティの値である形。例外ファイルは共通
    const problem = [boundaryProblem(r.rego, fail, pass), crossFieldProblem(r.rego, fail, pass)].filter(Boolean).join('; ');
    if (problem) flagged.set(r.id, problem);
  }
  // 新しく緩いペアが入ってきたら、直すか例外ファイルに理由を書くまで赤いまま
  expect([...flagged].filter(([id]) => !exceptions.has(id)).map(([id, p]) => `${id}: ${p}`)).toEqual([]);
  // 直ったルールの行は残さない（#178 の残作業カウントを嘘にしないため）
  expect([...exceptions.keys()].filter((id) => !flagged.has(id))).toEqual([]);
});

/**
 * 「省略を値として読む」書き方を機械で止める（scripts/lint-rules.ts）。to_number の直呼びは
 * 例外なしで禁止、object.get のインライン既定値も例外なしで禁止（サービスの既定値は rules/_defaults.yaml に出典付きで書く）。
 */
describe('rule lint (scripts/lint-rules.ts)', () => {
  test('the rule pack has no lint problems', () => {
    const rulesDir = path.join(root, 'rules');
    expect(lintProblems(lintRules(rulesDir))).toEqual([]);
  });

  test('to_number is flagged everywhere but in the value lib, comments aside', () => {
    const rego = 'x := to_number(v) # to_number(null) is 0\ny := _pf_tonum(v)\nz := "to_number(1)"\n';
    expect(lintRego('a/pf-a/rule.rego', rego).map((f) => [f.check, f.line])).toEqual([['raw-to-number', 1]]);
    expect(lintRego(path.join('_lib', 'value.rego'), rego)).toEqual([]);
  });

  test('a sprintf pattern that puts %s inside [...] is flagged', () => {
    // pf-sfn-express-unsupported: "[%s](:2)?$" read function:translate as .waitForTaskToken
    expect(lintRego('f', 'x if regex.match(sprintf("[%s](:2)?$", [pat]), res)').map((f) => f.check)).toEqual(['regex-class-interpolation']);
    expect(lintRego('f', 'x if regex.match(sprintf("[^%v]", [c]), res)')).toHaveLength(1);
    expect(lintRego('f', 'x if regex.match(sprintf("^%s:[0-9]+$", [p]), res)')).toEqual([]);
    // メッセージの [%s] は正規表現ではない
    expect(lintRego('f', 'm := sprintf("value [%s] is invalid", [v])')).toEqual([]);
  });

  test('object.get defaults that read an omitted value as a service value are flagged', () => {
    const flagged = ['"V1"', '0', '-1', 'false', 'true', '""', '"GENEVE"'];
    const safe = ['null', '"__pf_absent"', '"__pf_other"', '[]', '{}', '"<unnamed>"', '"(unset)"', 'v.index'];
    for (const d of flagged) expect(lintRego('f', `x := object.get(o, "K", ${d})`)).toHaveLength(1);
    for (const d of safe) expect(lintRego('f', `x := object.get(o, "K", ${d})`)).toEqual([]);
    // 入れ子の呼び出しでも最外の 3 引数目だけを見る
    expect(lintRego('f', 'x := object.get(object.get(o, "A", {}), "B", null)')).toEqual([]);
    expect(lintRego('f', 'x := object.get(object.get(o, "A", {}), "B", "x,y")')).toHaveLength(1);
  });

  test('a variable bound to a service-value literal in the same body is flagged like the literal', () => {
    const body = (bind: string) => `deny contains r if {\n  ${bind}\n  t := object.get(o, "PipelineType", d)\n  r := t\n}\n`;
    expect(lintRego('f', body('d := "V1"')).map((f) => f.line)).toEqual([3]);
    expect(lintRego('f', body('d = 0'))).toHaveLength(1);
    expect(lintRego('f', body('d := "__pf_absent"'))).toEqual([]);
    expect(lintRego('f', body('d == "V1"'))).toEqual([]);
    // 別のルール本体での束縛は別の変数
    expect(lintRego('f', `a if {\n  d := "V1"\n}\n${body('d := v.x')}`)).toEqual([]);
  });

  test('a clause that returns a value when the property is omitted is flagged (#461)', () => {
    const flagged = [
      '_t(name) := "default" if _pf_ec2lib_absent(name, "Tenancy")',
      '_t(name) := "Standard" if {\n\tobject.get(input.resources[name].properties, "Tier", "__pf_absent") == "__pf_absent"\n}',
      '_t(name) := 0 if not _pf_x_has(o, "WaitTimeInMinutes")',
      '_t(name) := "ON_DEMAND" if {\n\tobject.get(p, "BillingMode", null) == null\n}',
    ];
    for (const r of flagged) expect(lintRego('f', `${r}\n`).map((f) => f.check)).toEqual(['absent-clause']);
    // the absence test is the condition, a property path or a display name is not a value
    const safe = [
      '_t(name) := "default" if _pf_present(name, "Tenancy")',
      '_t(name) := "Properties.Definition" if _pf_absent(name, "DefinitionString")',
      '_t(name) := "<unset>" if _pf_absent(name, "Tier")',
      '_t(name) := v if _pf_absent(name, "Tier")',
    ];
    for (const r of safe) expect(lintRego('f', `${r}\n`)).toEqual([]);
  });

  test('an absent clause is a problem and points at the ledger', () => {
    const f = { check: 'absent-clause' as const, file: 'a.rego', line: 2, text: '_t "default"' };
    expect(lintProblems([f])[0]).toMatch(/a\.rego:2: _t returns "default" when the property is omitted.*_defaults\.yaml/);
  });

  test('every finding is a problem, and an inline default points at the ledger', () => {
    const ps = lintProblems([{ check: 'inline-default', file: 'a.rego', line: 3, text: 't' }]);
    expect(ps).toHaveLength(1);
    expect(ps[0]).toMatch(/a\.rego:3: .*rules\/_defaults\.yaml.*_pf_default/);
  });
});

/**
 * ②④: 重大度は根拠の性質から決まる。手書きのリストは台帳（rules/_lists.yaml）に載せ、
 * AWS が値を足していく集合を許可リストで閉じた検査は、突き合わせテストが無いかぎり WARN。
 */
describe('severity follows the evidence (scripts/confidence.ts)', () => {
  const rulesDir = path.join(root, 'rules');
  const entries = readLists(path.join(rulesDir, '_lists.yaml'));

  test('every hand-written list is in rules/_lists.yaml, and every entry still exists', () => {
    expect(listRegistryProblems(rulesDir, entries)).toEqual([]);
  });

  test('no ERROR finding rests on a growing allow-list or on state outside the template', () => {
    const blocks = violationBlocks(rulesDir, entries);
    const problems: string[] = [];
    for (const service of fs.readdirSync(rulesDir)) {
      const sdir = path.join(rulesDir, service);
      if (service.startsWith('_') || !fs.statSync(sdir).isDirectory()) continue;
      for (const id of fs.readdirSync(sdir)) {
        const meta = YAML.parse(fs.readFileSync(path.join(sdir, id, 'meta.yaml'), 'utf8'));
        problems.push(...confidenceProblems({ id, assumes: meta.assumes }, blocks));
      }
    }
    expect(problems).toEqual([]);
  });

  test('literalLists finds big string sets and region / account tables, not small enums', () => {
    const big = `_pf_x_big := {${Array.from({ length: 8 }, (_, i) => `"v${i}"`).join(', ')}}\n`;
    const small = '_pf_x_small := {"a", "b", "c"}\n';
    const regions = '_pf_x_map := {"a": {"us-east-1", "eu-west-1"}, "b": {"ap-northeast-1"}}\n';
    expect(literalLists(`package cdk_preflight\n\n${big}${small}${regions}`).sort()).toEqual(['_pf_x_big', '_pf_x_map']);
  });

  test('a block that reads a weak list through a helper must be WARN; the other blocks of the rule are not touched', () => {
    const blocks = [
      { id: 'pf-x', severity: 'ERROR', line: 3, weakLists: ['_pf_x_known'] },
      { id: 'pf-x', severity: 'ERROR', line: 9, weakLists: [] },
    ];
    expect(confidenceProblems({ id: 'pf-x' }, blocks)).toEqual([expect.stringMatching(/rule.rego:3\) must emit WARN/)]);
    expect(confidenceProblems({ id: 'pf-x' }, [{ ...blocks[0], severity: 'WARN' }, blocks[1]])).toEqual([]);
    expect(confidenceProblems({ id: 'pf-x', assumes: ['outside-template'] }, [blocks[1]])).toEqual([expect.stringMatching(/outside the template/)]);
    expect(confidenceProblems({ id: 'pf-x', assumes: ['typo'] }, [])).toEqual([expect.stringMatching(/unknown meta.assumes/)]);
  });
});

/**
 * 省略時の値の台帳（rules/_defaults.yaml）。ルールが「省略はこの値」と読んでよいのは、出典付きで
 * 宣言したものだけ。宣言の無い _pf_default は bundle-rules が拒否し、読まれない宣言も残さない。
 */
describe('declared defaults (rules/_defaults.yaml)', () => {
  test('every _pf_default call is declared by its own module and every declaration is read', () => {
    const defaults = readDefaults(root);
    expect(defaults.length).toBeGreaterThan(0);
    const libs = collectLibs(root);
    expect(libs.map((l) => l.name)).toContain(DEFAULTS_MODULE);
    expect(defaultsProblems(defaults, [
      ...collectRules(root).map((r) => ({ owner: r.id, rego: r.rego })),
      ...libs.filter((l) => l.name !== DEFAULTS_MODULE).map((l) => ({ owner: l.name, rego: l.rego })),
    ])).toEqual([]);
    for (const d of defaults) expect(['deploy', 'docs', 'test']).toContain(d.basis);
    for (const d of defaults.filter((x) => x.basis === 'docs')) expect(d.source).toMatch(/^https:\/\/docs\.aws\.amazon\.com\//);
  });

  test('defaultsProblems catches an undeclared call, a foreign owner and an unread declaration', () => {
    const decl = [{ owner: 'pf-a', key: 'K', value: 1, basis: 'docs', source: 'https://docs.aws.amazon.com/x' }];
    expect(defaultsProblems(decl, [{ owner: 'pf-a', rego: 'x := object.get(o, "K", _pf_default("pf-a", "K"))' }])).toEqual([]);
    expect(defaultsProblems(decl, [{ owner: 'pf-a', rego: 'x := _pf_default("pf-a", "J")' }]))
      .toEqual([expect.stringMatching(/not declared/), expect.stringMatching(/pf-a.K is not read/)]);
    expect(defaultsProblems(decl, [{ owner: 'pf-b', rego: 'x := _pf_default("pf-a", "K")' }]))
      .toEqual([expect.stringMatching(/declare its own under pf-b/)]);
  });
});

/**
 * AMI によってはルートボリュームが DeleteOnTermination=false で、インスタンスを消しても残って課金される
 * （Storage Gateway の VTL、80GB。2026-12-22 の月次で 9 個）。スタックのリソースではないので後始末からも見えない。
 * Amazon Linux の AMI は消えるので外し、それ以外の AMI で起動するフィクスチャにはルートの指定を求める。
 */
test('fixtures that launch an AMI other than Amazon Linux delete its root volume', () => {
  const kept: string[] = [];
  let checked = 0;
  for (const r of collectRules(root)) {
    const dir = path.join(root, 'rules', r.service, r.id, 'templates');
    for (const f of fs.readdirSync(dir)) {
      const t = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
      for (const [id, res] of Object.entries<any>(t.Resources ?? {})) {
        if (res.Type !== 'AWS::EC2::Instance') continue;
        const image = res.Properties?.ImageId;
        const ami = JSON.stringify(image?.Ref ? t.Parameters?.[image.Ref]?.Default : image);
        if (image === undefined || ami?.includes('/aws/service/ami-amazon-linux-latest/')) continue;
        checked++;
        const disks: any[] = res.Properties.BlockDeviceMappings ?? [];
        if (!disks.some((d) => /^\/dev\/(xvda|sda1)$/.test(d.DeviceName) && d.Ebs?.DeleteOnTermination === true)) kept.push(`${r.id}/${f}: ${id}`);
      }
    }
  }
  expect(checked).toBeGreaterThan(0);
  expect(kept).toEqual([]);
});
