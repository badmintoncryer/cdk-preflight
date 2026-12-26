/**
 * rules/<service>/<rule-id>/{rule.rego, meta.yaml, templates/{fail,pass}.template.json}
 * を検証し、src/rules.generated.ts と docs/rules.md を生成する。
 * 生成物はコミット対象。鮮度は test/structure.test.ts が担保する。
 */
import * as fs from 'fs';
import * as path from 'path';
import * as YAML from 'yaml';

interface Meta {
  id: string;
  service: string;
  resourceTypes: string[];
  severity: string;
  title: string;
  constraintSource: string;
  upstream: string;
  repro?: { method: string; evidence?: string; expect?: string };
  addedOn?: string;
  /** Region the fixture harness evaluates this rule's templates in (default us-east-1). */
  fixtureRegion?: string;
  /** The bundled engine blocks the fail template by itself from this version on (AGENTS.md "Rule lifecycle"). */
  supersededBy?: SupersededBy;
  /** Reported false positives, each pinned by templates/pass.<issue>.template.json (AGENTS.md "Fixing a false positive"). */
  regressions?: unknown;
  /** Why the monthly account cannot deploy this rule's fixtures (an account-level feature it lacks); the monthly run reports it SKIPPED. */
  monthlySkip?: unknown;
}

export interface SupersededBy {
  /** First @aws/cloudformation-validate version whose bare engine reports ERROR/FATAL on the fail template. */
  engine: string;
  /** First aws-cdk-lib release that bundles that engine (or a later one). */
  cdk: string;
  /** Engine rule ids that block it. */
  engineRules: string[];
}

/** Shared helper module under rules/_lib/, loaded ahead of every rule (never emits diagnostics). */
export interface BundledLib {
  name: string;
  rego: string;
}

export interface BundledRule {
  id: string;
  service: string;
  severity: string;
  title: string;
  upstream: string;
  resourceTypes: string[];
  fixtureRegion?: string;
  supersededBy?: SupersededBy;
  rego: string;
}

const SEVERITIES = ['FATAL', 'ERROR', 'WARN', 'INFO'];
const UPSTREAMS = ['none', 'pending-engine', 'cfn-schema', 'engine-pr', 'retired'];
const REPRO_METHODS = ['real-deploy', 'research-case', 'doc-only'];

const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$/;

/**
 * supersededBy の形と upstream との整合。supersededBy があるルールは upstream: retired、
 * retired は supersededBy 付きでしか名乗れない（版の記録が無い retired は何も省けない）。
 */
export function supersededProblem(upstream: string, s: SupersededBy | undefined): string | undefined {
  if (s === undefined) {
    return upstream === 'retired' ? 'upstream: retired requires meta.supersededBy' : undefined;
  }
  if (upstream !== 'retired') return 'meta.supersededBy requires upstream: retired';
  if (typeof s.engine !== 'string' || !SEMVER.test(s.engine)) return 'meta.supersededBy.engine must be a version like 1.12.1';
  if (typeof s.cdk !== 'string' || !SEMVER.test(s.cdk)) return 'meta.supersededBy.cdk must be a version like 2.271.0';
  if (!Array.isArray(s.engineRules) || s.engineRules.length === 0 || !s.engineRules.every((r) => typeof r === 'string')) {
    return 'meta.supersededBy.engineRules must be a non-empty list of engine rule ids';
  }
  return undefined;
}

/**
 * 報告された誤検知 1 件。templates/pass.<issue>.template.json に報告の形をそのまま置き、
 * ルールがそこで鳴らないことを test/rule-table.ts が見続ける（直した形が後の変更で戻らないように）。
 * region は報告者がデプロイしたリージョン（deploy_region を読むルールの誤検知はそこでしか再現しない）。
 */
export interface Regression {
  readonly issue: number;
  readonly region?: string;
}

const REGION_ID = /^[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-\d$/;

/**
 * 分岐ごとの fail テンプレート `templates/fail.<name>.template.json`（AGENTS.md "Branch sweep"）。
 * CloudFormation は最初の失敗でロールバックするので、1 枚の fail テンプレートで実機に測れるのは
 * 実質 1 つの分岐だけ。分岐ごとに 1 枚置き、実機ゲートと月次はそれぞれを別のスタックで出す。
 * 名前は小文字・数字・ハイフン（数字だけの名前は pass.<issue> と紛れるので取らない）。
 */
export const FAIL_VARIANT = /^fail\.([a-z][a-z0-9-]{0,39})\.template\.json$/;
export function failVariants(files: readonly string[]): string[] {
  return files.map((f) => FAIL_VARIANT.exec(f)?.[1]).filter((n): n is string => n !== undefined).sort();
}

/**
 * 分岐の fail テンプレートと meta.repro の `expect-<name>` との 1 対 1。real-deploy のルールでは、
 * 分岐ごとの拒否文を repro.expect と同じ書式（1 行、" と \ なし、evidence に逐語）で持つ。
 * 名前の形に合わない fail.*.template.json は、どのテストにも実機にも乗らないので落とす。
 */
export function variantProblem(
  repro: { method: string; evidence?: string } & Record<string, unknown>,
  files: readonly string[],
  raw: string,
): string | undefined {
  const stray = files.find((f) => /^fail\..+\.template\.json$/.test(f) && f !== 'fail.template.json' && !FAIL_VARIANT.test(f));
  if (stray) return `templates/${stray}: a branch fail template is named fail.<name>.template.json, <name> lower-case letters, digits and hyphens, starting with a letter`;
  const names = failVariants(files);
  const keys = Object.keys(repro).filter((k) => k.startsWith('expect-')).map((k) => k.slice('expect-'.length));
  const orphan = keys.find((k) => !names.includes(k));
  if (orphan) return `meta.repro.expect-${orphan} has no templates/fail.${orphan}.template.json`;
  if (repro.method !== 'real-deploy') return undefined;
  for (const n of names) {
    const ex = repro[`expect-${n}`];
    if (ex === undefined) return `templates/fail.${n}.template.json needs meta.repro.expect-${n}: the part of its observed rejection that names the constraint`;
    const line = raw.match(new RegExp(`^\\s+expect-${n}:\\s*"(.*)"\\s*$`, 'm'))?.[1];
    if (typeof ex !== 'string' || /["\\\n]/.test(ex) || line !== ex) {
      return `meta.repro.expect-${n} must be written on one line as expect-${n}: "<fragment>" with no " or \\ inside (bench/verify-rule.sh reads it with sed)`;
    }
    if (ex.trim().length < 8) return `meta.repro.expect-${n} is too short to tell the constraint apart from any other failure`;
    if (!repro.evidence?.includes(ex)) return `meta.repro.expect-${n} must appear verbatim in meta.repro.evidence`;
  }
  return undefined;
}

/**
 * meta.monthlySkip: 月次の検証アカウントではアカウント単位の機能が無く、fixture が制約に届かない
 * ルール（#429: Lambda の tenancy）。月次は SKIPPED として行を出し、毎月同じ INCONCLUSIVE を
 * 積まない。理由は issue 番号つきで書き、bench/verify-all.sh が sed で読むので 1 行の
 * ダブルクォート文字列に縛る。測れるアカウント（bench）での再測定は手で行う。
 */
export function monthlySkipProblem(raw: unknown, metaRaw: string): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || /["\\\n]/.test(raw) || metaRaw.match(/^monthlySkip:\s*"(.*)"\s*$/m)?.[1] !== raw) {
    return 'meta.monthlySkip must be written on one line as monthlySkip: "<reason>" with no " or \\ inside (bench/verify-all.sh reads it with sed)';
  }
  if (!/#\d+/.test(raw)) return 'meta.monthlySkip must name the issue that tracks why the monthly account cannot run it (#<n>)';
  return undefined;
}

/** pass.<n>.template.json の名前。 */
export function regressionFile(issue: number): string {
  return `pass.${issue}.template.json`;
}

/**
 * meta.regressions の形と、templates/ に置いた pass.<n>.template.json との 1 対 1。
 * 宣言だけでファイルが無い、ファイルだけで宣言が無い（＝どのテストにも乗らない）、の両方を落とす。
 */
export function regressionProblem(raw: unknown, files: readonly string[]): string | undefined {
  const extra = files.filter((f) => /^pass\.[^.]+\.template\.json$/.test(f)).sort();
  if (raw === undefined) {
    return extra.length > 0 ? `templates/${extra[0]} is not declared in meta.regressions` : undefined;
  }
  if (!Array.isArray(raw) || raw.length === 0) return 'meta.regressions must be a non-empty list of { issue, region? }';
  const seen = new Set<number>();
  for (const r of raw) {
    if (typeof r !== 'object' || r === null || Array.isArray(r)) return 'meta.regressions entries must be { issue: <number>, region?: <region> }';
    const keys = Object.keys(r);
    const bad = keys.find((k) => k !== 'issue' && k !== 'region');
    if (bad) return `meta.regressions: unknown key ${bad}`;
    const { issue, region } = r as { issue?: unknown; region?: unknown };
    if (typeof issue !== 'number' || !Number.isInteger(issue) || issue <= 0) return 'meta.regressions[].issue must be the GitHub issue number';
    if (region !== undefined && (typeof region !== 'string' || !REGION_ID.test(region))) {
      return `meta.regressions: #${issue} region must be a Region id like ap-northeast-1`;
    }
    if (seen.has(issue)) return `meta.regressions lists #${issue} twice`;
    seen.add(issue);
    if (!files.includes(regressionFile(issue))) return `meta.regressions lists #${issue} but templates/${regressionFile(issue)} is missing`;
  }
  const stray = extra.find((f) => !seen.has(Number(f.split('.')[1])));
  return stray ? `templates/${stray} is not declared in meta.regressions` : undefined;
}

/** ルールのディレクトリから meta.regressions を読む（検証は collectRules が済ませている前提）。 */
export function readRegressions(rdir: string): Regression[] {
  const meta = YAML.parse(fs.readFileSync(path.join(rdir, 'meta.yaml'), 'utf8')) as Meta;
  return Array.isArray(meta.regressions) ? meta.regressions as Regression[] : [];
}

/** エンジン診断のうち、重複判定に使う部分。 */
export interface Finding {
  readonly ruleId: string;
  readonly severity: string;
  readonly source?: string;
  readonly propertyPath?: string;
  readonly entity?: { readonly logicalId?: string };
}

/**
 * own（ルール自身の指摘）のうち、エンジンの ERROR/FATAL が同じリソースの同じプロパティ（祖先・子孫を
 * 含む）で指摘していないもの。空ならエンジンがルールの指摘をすべて覆っている＝supersededBy にできる。
 * fail テンプレートを「エンジンが止めた」だけで判定すると、ケースを複数並べたフィクスチャの 1 ケースに
 * 別の制約が当たっただけで重複扱いになる（2026-09-28、pf-ec2-sg-port-range: E9002 は FromPort > ToPort
 * の 1 ケースだけを止め、範囲外の 2 ケースは素通りだった）。
 */
export function uncoveredFindings(own: Finding[], engine: Finding[]): Finding[] {
  const blockers = engine.filter((d) => d.source !== 'CUSTOM' && (d.severity === 'ERROR' || d.severity === 'FATAL')
    && d.entity?.logicalId && d.propertyPath);
  const related = (a: string, b: string) => a === b || a.startsWith(`${b}.`) || b.startsWith(`${a}.`);
  return own.filter((m) => !blockers.some((x) => x.entity!.logicalId === m.entity?.logicalId
    && m.propertyPath !== undefined && related(x.propertyPath!, m.propertyPath)));
}

const ISO_DATE = /\d{4}-\d{2}-\d{2}/;
const AWS_REGION = /\b(?:af|ap|ca|cn|eu|eusc|il|me|mx|sa|us)(?:-[a-z]+)+-\d\b/;

/**
 * repro.evidence の最低要件。PR CI は実機デプロイを回さない（fork PR に自アカウントへの
 * 任意デプロイを許すことになるため）ので、real-deploy 宣言には bench 実測行そのもの
 * ——日付とリージョン——の貼り付けを機械的に要求して、口頭の「動作確認済み」を弾く。
 * 問題があればメッセージを返す。
 */
export function evidenceProblem(repro: { method: string; evidence?: string }): string | undefined {
  const ev = repro.evidence?.trim();
  if (!ev) return 'meta.repro.evidence is required';
  if (repro.method !== 'real-deploy') return undefined;
  if (!ISO_DATE.test(ev) || !AWS_REGION.test(ev)) {
    return 'meta.repro.method=real-deploy requires evidence quoting the bench run, with a YYYY-MM-DD date and a region (e.g. "bench 2026-09-03 ap-northeast-1: ... -> ROLLBACK_COMPLETE")';
  }
  return undefined;
}

/**
 * repro.expect は fail の拒否文が逐語で含むべき断片で、bench/verify-rule.sh が毎月これと照合する
 * （#264。倒れたことだけを見ていた頃は、別の理由で倒れても verified になった）。月次ランナーには
 * YAML パーサが無く sed で読むので、書式を 1 行の `expect: "<断片>"` に縛って " と \ を禁じる。
 * 値は evidence に逐語で含まれること: 実機で見た文面であって、書き手の言い換えではない。
 */
export const EXPECT_REQUIRED_FROM = '2026-09-27';
export function expectProblem(
  repro: { method: string; evidence?: string; expect?: unknown },
  addedOn: unknown,
  raw: string,
): string | undefined {
  const ex = repro.expect;
  if (ex === undefined) {
    if (repro.method !== 'real-deploy') return undefined;
    // 無い addedOn を '' と読むと締め切りより前に並び、expect の要求を素通りする
    if (typeof addedOn !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(addedOn)) return 'meta.addedOn must be a YYYY-MM-DD date for a real-deploy rule';
    if (addedOn < EXPECT_REQUIRED_FROM) return undefined;
    return `meta.repro.expect is required for real-deploy rules added on or after ${EXPECT_REQUIRED_FROM}: quote the part of the observed rejection that names the constraint`;
  }
  if (typeof ex !== 'string' || /["\\\n]/.test(ex) || raw.match(/^\s+expect:\s*"(.*)"\s*$/m)?.[1] !== ex) {
    return 'meta.repro.expect must be written on one line as expect: "<fragment>" with no " or \\ inside (bench/verify-rule.sh reads it with sed)';
  }
  if (ex.trim().length < 8) return 'meta.repro.expect is too short to tell the constraint apart from any other failure';
  if (!repro.evidence?.includes(ex)) return 'meta.repro.expect must appear verbatim in meta.repro.evidence';
  return undefined;
}

/**
 * 実行時の severity は rego の `make_diag_full` 第 2 引数が持っており、`meta.yaml#severity`
 * はドキュメントにしか出ない。両者がずれると「表では WARN なのに synth が落ちる」に
 * なるので、ここで一致を強制する。複数の violation ブロックを持つルールは全部を見る。
 *
 * ブロックごとに重大度が違ってよい（scripts/confidence.ts: 手書きの許可リストに頼る検査だけを
 * WARN にし、同じルールの残りは ERROR で止める）。meta.severity はそのルールが synth を
 * 止めうるかを表すので、出しうる最も重いもの（ERROR が 1 つでもあれば ERROR）と一致させる。
 */
export function severityProblem(id: string, severity: string, rego: string): string | undefined {
  const emitted = new Set(
    [...rego.matchAll(/make_diag_full\(\s*"([^"]+)"\s*,\s*"([A-Z]+)"/g)]
      .filter((m) => m[1] === id)
      .map((m) => m[2]),
  );
  if (emitted.size === 0) return 'rule.rego must emit its own rule id through make_diag_full';
  const top = emitted.has('ERROR') ? 'ERROR' : emitted.size === 1 ? [...emitted][0] : undefined;
  if (top === severity) return undefined;
  const wrong = [...emitted].filter((s) => s !== severity);
  return `rule.rego emits ${(wrong.length ? wrong : [...emitted]).sort().join('/')} but meta.severity is ${severity}; meta.severity must be the heaviest severity make_diag_full emits, since that one decides whether the rule can fail synth`;
}

/**
 * `doc-only` は「デプロイが失敗するところを一度も見ていない」という意味なので、
 * synth を止める resolution にはしない。WARN ならレポートには載り、合成は通る。
 */
export function docOnlyProblem(repro: { method: string }, severity: string): string | undefined {
  if (repro.method !== 'doc-only' || severity === 'WARN') return undefined;
  return `meta.repro.method=doc-only requires severity WARN (got ${severity}); a constraint no deploy has been observed to reject must not fail synth`;
}

/**
 * enforce プラグインはルールを service ごとに 1 モジュールへ結合して読み込むので
 * （src/private/enforce.ts#mergeRuleModules）、結合時に落とせるヘッダ——
 * `package cdk_preflight` と `import rego.v1`——以外のものが混じっていてはいけない。
 * 別の import を書いたルールが黙って import 無しで結合されるのを防ぐ。
 */
/**
 * フィクスチャに現れうる「量」を 3 つのプールに集める。数値はテンプレートを生の文字列として
 * 走査するので、文字列に包まれた数（`"512"`）も拾う——rego 側が to_number で読む値がこれ。
 * 文字列長はエスケープを展開しないので `\n` は 2 文字と数える（境界ちょうどの値に
 * エスケープを混ぜないかぎり実害はない）。
 */
function fixturePools(raw: string) {
  const nums = new Set<number>([...raw.matchAll(/-?\d+(?:\.\d+)?/g)].map((m) => Number(m[0])));
  // JSON のエスケープを戻してから数える。rego の count(v) が見るのは解けた後の文字列なので、
  // 生のテキストのまま数えると TXT レコードのような `\"` を含む値でプールがずれる。
  const lens = new Set<number>([...raw.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => JSON.parse(`"${m[1]}"`).length));
  const sizes = new Set<number>();
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) {
      sizes.add(v.length);
      v.forEach(walk);
    } else if (v && typeof v === 'object') {
      sizes.add(Object.keys(v).length);
      Object.values(v).forEach(walk);
    }
  };
  walk(JSON.parse(raw));
  return { nums, lens, sizes };
}

// count(...) の引数は 1 段だけ入れ子を許す。`count(split(v, \":\")) < 6` のような書き方は
// `[^)]*` だと最初の \")\" で止まって比較ごと取り逃がす（＝緩いペアが黙って通る）。
// 左辺は呼び出しなら何でも受ける。`to_number(k) > 599` や `abs(n) > 90` を count(...) だけに
// 絞っていたときは、しきい値ごと存在しないことになって緩いペアが黙って通っていた。
function stripRegoComments(src: string): string {
  const out = [...src];
  let quote: string | null = null;
  for (let i = 0; i < out.length; i++) {
    const c = out[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === '`') {
      quote = c;
      continue;
    }
    if (c === '#') {
      while (i < out.length && out[i] !== '\n') out[i++] = ' ';
    }
  }
  return out.join('');
}

// `mn := to_number(resolve(name, "Properties.InstanceMaintenancePolicy.MinHealthyPercentage"))`
// -> MinHealthyPercentage。しきい値がテンプレートのどのプロパティに掛かるかを辿る。
// 辿れない形（ヘルパー越し、算術を挟むもの、添字だけのもの）は undefined。
function keyFor(v: string, block: string): string | undefined {
  const m = new RegExp(`(?:^|\\n)\\s*${v}(?:_raw)?\\s*:=\\s*(.*)`).exec(block);
  if (!m) return undefined;
  let expr = m[1];
  const via = /(?:to_number|_pf_tonum)\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)/.exec(expr);
  if (via) expr = new RegExp(`(?:^|\\n)\\s*${via[1]}\\s*:=\\s*(.*)`).exec(block)?.[1] ?? expr;
  const quoted = [...expr.matchAll(/"([^"]*)"/g)].map((q) => q[1]).filter((q) => !q.startsWith('__pf'));
  // 足し合わせた値は 1 つのプロパティではない。`total := a + b + c` を最後の名前で代表させると
  // 見当違いのプロパティと突き合わせる。算術が混ざった代入は解決できないものとして黙る。
  if (/[+*/]|\s-\s/.test(expr.replace(/"[^"]*"/g, ''))) return undefined;
  const seg = quoted.pop()?.split('.').pop();
  return seg && /^[A-Za-z][A-Za-z0-9]*$/.test(seg) ? seg : undefined;
}

/** テンプレートに現れるそのキーの数値を全部集める（文字列で書かれた数値も数える）。 */
function valuesOf(json: string, key: string): number[] {
  const out: number[] = [];
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        if (k === key && (typeof x === 'number' || (typeof x === 'string' && /^-?\d+(\.\d+)?$/.test(x)))) out.push(Number(x));
        walk(x);
      }
    }
  };
  walk(JSON.parse(json));
  return out;
}

// 右辺は数字のほか名前も受ける。`size > _pf_x_max` や `count(u) > mx` のしきい値は定数や
// テーブルに置かれていることが多く、数字だけを見ていたときは閾値ゼロ件として素通りしていた（#362）。
const THRESHOLD = /([A-Za-z_][A-Za-z0-9_.]*\((?:[^()]|\([^()]*\))*\)|[A-Za-z_][A-Za-z0-9_.]*)\s*(<=|>=|<|>)\s*(-?\d+(?:\.\d+)?\b|[A-Za-z_][A-Za-z0-9_]*\b(?![.(\[]))/g;

/**
 * AGENTS.md 原則 2 の「両方のフィクスチャが境界に乗る」の機械チェック。rego のしきい値ごとに
 * 「違反する中で限界に最も近い値」が fail テンプレートに、「限界そのもの」が pass テンプレートに
 * 現れることを要求する。緩いペアはルールの向きしか証明しない（`count(v) < 20` は fail が
 * 5 文字なら定数が `< 10` でも鳴る）。
 *
 * 見るのは絶対値 2 以上の整数しきい値だけ。`count(x) > 0` や `n < 1` は存在チェックや
 * 空判定として書かれることが多く、そこを数えると検出のほとんどが偽陽性になる。
 * 小数のしきい値は「隣の値」が定義できないので対象外。
 * ヒューリスティックなので取り違えは残る（ARN を割った断片数のようなガードも拾う）:
 * 順序の無い制約として除外するものは rules/_boundary-exceptions.txt に理由付きで書く。
 */
export function boundaryProblem(rego: string, fail: string, pass: string): string | undefined {
  // 行コメントはロジックではない。`# x <= 23` と書いてあるだけの値をしきい値として
  // 要求してしまうので、走査の前に落とす。文字列の中の `#`（URL のフラグメント）を
  // 巻き込まないよう引用符の外だけを見て、長さは保って位置をずらさない。
  rego = stripRegoComments(rego);
  // `n := count(x)` と置いてから `n > 50` と書くのがこのリポジトリの標準形なので、代入を辿って
  // 「何を数えた値か」まで見る。数えた対象が配列なら要素数と、文字列なら長さと突き合わせる
  // ——どちらか決められないときだけ両方見る（偶然の一致を許すが、見当違いのプールで
  // 誤検出するよりましなので）。
  //
  // 代入はルール本体ごとに見る。1 つのモジュールの中で `n` が別の本体では別のものを
  // 指すのはふつうにあり、まとめて 1 つの表にすると片方が上書きされて見当違いの
  // プールと突き合わせてしまう（誤検出も見逃しも出る）。トップレベルの定義だけは
  // どの本体からも呼べるので全体で共有する。
  const blocks: string[] = [];
  let cur = '';
  let depth = 0;
  for (const line of rego.split('\n')) {
    cur += line + '\n';
    depth += (line.match(/\{/g) ?? []).length - (line.match(/\}/g) ?? []).length;
    if (depth <= 0 && line.trimEnd() === '}') {
      blocks.push(cur);
      cur = '';
      depth = 0;
    }
  }
  if (cur.trim()) blocks.push(cur);

  const ASSIGN = /([A-Za-z_][A-Za-z0-9_]*)(?:\([^)]*\))?\s*:=\s*(.*)/g;
  // `_pf_x_n(g, k) := count([...])` のようなトップレベル定義。呼び出しを本体まで辿るのに使う
  const shared = new Map([...rego.matchAll(/^([A-Za-z_][A-Za-z0-9_]*)(?:\([^)]*\))?\s*:=\s*(.*)/gm)].map((m) => [m[1], m[2]] as const));

  const ARRAYISH = /flatten_list\(|(?:^|[^A-Za-z0-9_)\]])\[|object\.keys\(|resources_of_type\(|\{[a-z]/;
  // object.get(x, "k", d) が返すものは d が教えてくれる: [] なら配列、"" なら文字列。
  // それ以外（"__pf_absent" のような番兵）は決められないので両方見る。
  const GET_ARRAY = /object\.get\([^()]*,\s*(?:\[\]|\{\})\s*\)/;
  const GET_STRING = /object\.get\([^()]*,\s*""\s*\)/;

  // `_pf_x_ok(v) if { n <= 100 }` を `not _pf_x_ok(...)` で使うのが、この直接比較と並ぶ
  // もう 1 つの標準形。守れている向きに書かれた比較なので、境界を出す前に裏返す。
  // そのままだと fail に 100、pass に 101 を要求してしまう（向きが逆）。
  // `_pf_x_tbl := {"io1": 4, "st1": 125}` のような数値テーブル。複数行に分けて書くのがふつうなので
  // 行単位の代入表では中身が取れない。閉じ括弧までを読んで「キー → 数」にする。
  const tables = new Map<string, Map<string, number>>();
  for (const m of rego.matchAll(/^([A-Za-z_][A-Za-z0-9_]*)\s*:=\s*\{([^{}]*)\}/gm)) {
    const entries = [...m[2].matchAll(/"([^"]+)"\s*:\s*(-?\d+(?:\.\d+)?)\s*(?:,|$)/gm)].map((e) => [e[1], Number(e[2])] as const);
    if (entries.length) tables.set(m[1], new Map(entries));
  }
  // テーブルのどの行が効くかはテンプレート次第なので、フィクスチャに文字列として現れるキーを使う。
  // ARN の断片をキーにするルール（`split(arn, ":")[2]` のサービス名）もあるので `:sqs:` の形も数える。
  // どのキーも現れなければ判断できない。黙ると素通りに戻るので、例外リストへの記載を求める。
  const unresolved: string[] = [];

  const negated = new Set([...rego.matchAll(/\bnot\s+([A-Za-z_][A-Za-z0-9_]*)/g)].map((m) => m[1]));
  const FLIP: Record<string, string> = { '<': '>=', '<=': '>', '>': '<=', '>=': '<' };

  type Threshold = { counted: boolean; kind: 'array' | 'string' | 'both'; op: string; n: number; key: string | undefined };
  const thresholdsOf = (block: string): Threshold[] => {
    const assigned = new Map(shared);
    for (const m of block.matchAll(ASSIGN)) assigned.set(m[1], m[2]);
    const deref = (expr: string): string => {
      let e = expr.trim();
      for (let i = 0; i < 4; i++) {
        const call = /^([A-Za-z_][A-Za-z0-9_]*)\s*\(.*\)$/.exec(e);
        const body = call && assigned.get(call[1]);
        if (!body) return e;
        e = body.trim();
      }
      return e;
    };
    // `count(split(arn, ":")) >= 6` は ARN の形が壊れていないかのガードで、順序のある制約ではない。
    // 数えているのが split の結果なら、そのしきい値は境界の対象から外す。
    const kindOf = (expr: string): 'array' | 'string' | 'both' | 'shape' => {
      const inner = /^count\((.*)\)$/.exec(expr.trim())?.[1] ?? expr;
      const v = inner.trim();
      // rego が型を宣言していればそれが答え。`ev := resolve(...)` のあとに `is_object(ev)` と
      // 書いてあるなら、数えているのはマップの要素数であって文字列長ではない。resolve() は
      // 文字列も配列もマップも返すので、この宣言が無いときだけ下の推測に回す
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(v)) {
        if (new RegExp(`\\bis_string\\(${v}\\)`).test(block)) return 'string';
        if (new RegExp(`\\bis_(?:object|array)\\(${v}\\)`).test(block)) return 'array';
      }
      const src = deref(assigned.get(v) ?? inner);
      if (/\bsplit\(/.test(src)) return 'shape';
      if (GET_STRING.test(src)) return 'string';
      if (GET_ARRAY.test(src) || ARRAYISH.test(src)) return 'array';
      if (/resolve\(|json\.marshal\(|sprintf\(/.test(src)) return 'string';
      return 'both';
    };
    // 診断メッセージや修正案の文面にも `>= 31` のような比較が出てくる。文字列の中は
    // ロジックではないので、しきい値を探す前に落とす（長さを保って位置はずらさない）。
    const code = block.replace(/"(?:[^"\\\n]|\\.)*"|`[^`]*`/g, (m) => ' '.repeat(m.length));
    // どの定義の中の比較かは、その位置より前にある一番近い行頭の識別子で決まる。1 行の
    // 述語は閉じ括弧を持たないので次のブロックにくっついて切られる——ブロックの先頭では決められない。
    const owners = [...code.matchAll(/^([A-Za-z_][A-Za-z0-9_]*)/gm)].map((m) => [m.index ?? 0, m[1]] as const);
    const ownerAt = (i: number) => owners.filter(([at]) => at <= i).pop()?.[1] ?? '';
    // 右辺の名前を数に解く。数字の定数ならその値、テーブル引きならフィクスチャが使うキーの値。
    // 数に解けない名前（別プロパティの値など）は crossFieldProblem の担当なので空を返す。
    const limitsOf = (rhs: string): number[] => {
      if (/^-?\d/.test(rhs)) return [Number(rhs)];
      let v = rhs;
      for (let i = 0; i < 4; i++) {
        if (tables.has(v)) break;
        const next = assigned.get(v)?.trim();
        if (next === undefined) return [];
        if (/^-?\d+(?:\.\d+)?$/.test(next)) return [Number(next)];
        v = /^([A-Za-z_][A-Za-z0-9_]*)\[[^\]]*\]$/.exec(next)?.[1] ?? /^object\.get\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,/.exec(next)?.[1] ?? next;
      }
      const table = tables.get(v);
      if (!table) return [];
      const used = [...table].filter(([k]) => [fail, pass].some((t) => t.includes(`"${k}"`) || t.includes(`:${k}:`))).map(([, n]) => n);
      if (!used.length) unresolved.push(`no key of ${v} appears in either template`);
      return used;
    };
    return [...code.matchAll(THRESHOLD)]
      .flatMap((m) => limitsOf(m[3]).map((n) => ({ m, n })))
      .map(({ m, n }) => {
        const at = m.index ?? 0;
        const line = code.slice(code.lastIndexOf('\n', at) + 1, (code.indexOf('\n', at) + 1 || code.length) - 1);
        const expr = m[1].startsWith('count(') ? m[1] : deref(assigned.get(m[1]) ?? '');
        const op = negated.has(ownerAt(at)) ? FLIP[m[2]] : m[2];
        const counted = expr.trimStart().startsWith('count(');
        // 算術を挟む比較は左辺が 1 つの値ではない。`mx - mn > 100` の左辺を `mn` と読むと
        // 見当違いのプロパティに 101 を要求する（`shape` と同じく対象外にする）。
        // ヘルパーの中で計算した値（base64 から復号後のバイト数を出す `(count(s) * 3) / 4` など）も同じで、
        // テンプレートに現れる量ではない。
        const arith = /[*+/]|\s-\s/.test(line) || /[*+/]|\s-\s/.test(expr.replace(/"[^"]*"/g, ''));
        return { counted, kind: arith ? ('shape' as const) : kindOf(expr), op, n, key: counted || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(m[1]) ? undefined : keyFor(m[1], block) };
      })
      .filter((t): t is Threshold => t.kind !== 'shape' && Number.isInteger(t.n) && Math.abs(t.n) >= 2);
  };

  const thresholds = blocks.flatMap(thresholdsOf);
  const problems: string[] = [...new Set(unresolved)];
  if (thresholds.length === 0) return problems.length ? problems.join('; ') : undefined;
  const pools = { fail: fixturePools(fail), pass: fixturePools(pass) };
  for (const t of thresholds) {
    // 違反する中で限界に最も近い値 / 限界そのもの
    const tightest = t.op === '<' ? t.n - 1 : t.op === '<=' ? t.n : t.op === '>' ? t.n + 1 : t.n;
    const limit = t.op === '<' ? t.n : t.op === '<=' ? t.n + 1 : t.op === '>' ? t.n : t.n - 1;
    const has = (p: ReturnType<typeof fixturePools>, v: number, raw: string) => {
      if (!t.counted) {
        // 素の数値比較のプールは「テンプレートに現れる数字の並び全部」で、別の場所の同じ数に
        // 偶然当たる。しきい値の掛かるプロパティまで辿れて、そのキーがテンプレートにあるときは
        // その値だけを見る。辿れない・キーが無い（DashboardBody のような JSON 文字列の中など）
        // ときは従来どおり全部のプールに落とす——見えないものを赤にすると誤検出しか増えない。
        const xs = t.key ? valuesOf(raw, t.key) : [];
        return xs.length ? xs.includes(v) : p.nums.has(v);
      }
      if (t.kind === 'array') return p.sizes.has(v);
      if (t.kind === 'string') return p.lens.has(v);
      return p.lens.has(v) || p.sizes.has(v);
    };
    if (!has(pools.fail, tightest, fail)) problems.push(`fail template has no ${tightest} for \`${t.op} ${t.n}\``);
    if (!has(pools.pass, limit, pass)) problems.push(`pass template has no ${limit} for \`${t.op} ${t.n}\``);
  }
  return problems.length === 0 ? undefined : problems.join('; ');
}

/**
 * 原則 2 の「しきい値はリテラルでなくてもよい」側の機械チェック。`MinValue > MaxValue` のように
 * 限界が別プロパティの値である制約では、fail は 2 つの値が違反側に 1 だけずれた組を、pass は
 * 同値を持つ（同値で既に違反する `>=` / `<=` は逆で、fail が同値・pass が 1 ずれ）。
 * `MinValue 10 / MaxValue 1` はルールが `mn > mx + 5` でも鳴るので、定数も演算子も固定できない。
 *
 * 比較の両辺を代入から辿って「テンプレートのどのプロパティを読んだ値か」まで見る。辿れない形
 * （一意性のペア走査 `i < j`、ヘルパー越しの値、算術を挟むもの）は黙って対象外にする——
 * 見当違いのプロパティと突き合わせて誤検出するより、見えない範囲を正直に残すほうがましなので。
 * 両方のテンプレートに値が無いときも対象外（プロパティを省くのが正しい pass はふつうにある）。
 */
export function crossFieldProblem(rego: string, fail: string, pass: string): string | undefined {
  const src = stripRegoComments(rego);
  const blocks: string[] = [];
  let cur = '';
  let depth = 0;
  for (const line of src.split('\n')) {
    cur += line + '\n';
    depth += (line.match(/\{/g) ?? []).length - (line.match(/\}/g) ?? []).length;
    if (depth <= 0 && line.trimEnd() === '}') { blocks.push(cur); cur = ''; depth = 0; }
  }
  if (cur.trim()) blocks.push(cur);

  const negated = new Set([...src.matchAll(/\bnot\s+([A-Za-z_][A-Za-z0-9_]*)/g)].map((m) => m[1]));
  const FLIP: Record<string, string> = { '<': '>=', '<=': '>', '>': '<=', '>=': '<' };
  const problems: string[] = [];
  const seen = new Set<string>();
  for (const block of blocks) {
    const code = block.replace(/"(?:[^"\\\n]|\\.)*"|`[^`]*`/g, (m) => ' '.repeat(m.length));
    const owners = [...code.matchAll(/^([A-Za-z_][A-Za-z0-9_]*)/gm)].map((m) => [m.index ?? 0, m[1]] as const);
    const ownerAt = (i: number) => owners.filter(([at]) => at <= i).pop()?.[1] ?? '';
    for (const m of code.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*(<=|>=|<|>)\s*([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
      const at = m.index ?? 0;
      const line = code.slice(code.lastIndexOf('\n', at) + 1, (code.indexOf('\n', at) + 1 || code.length) - 1);
      // 算術を挟む比較（`n > s * 50` のような比率）は「1 ずれ」では測れない
      if (/[*+/]/.test(line)) continue;
      const ka = keyFor(m[1], block);
      const kb = keyFor(m[3], block);
      if (!ka || !kb) continue;
      const op = negated.has(ownerAt(at)) ? FLIP[m[2]] : m[2];
      const key = `${ka}${op}${kb}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const [dFail, dPass] = { '>': [1, 0], '>=': [0, -1], '<': [-1, 0], '<=': [0, 1] }[op]!;
      const near = (json: string, delta: number) => {
        const xs = valuesOf(json, ka);
        const ys = valuesOf(json, kb);
        if (!xs.length || !ys.length) return true; // 値が無いときは判定しない
        if (ka !== kb) return xs.some((x) => ys.some((y) => x - y === delta));
        return xs.some((x, i) => xs.some((y, j) => i !== j && x - y === delta));
      };
      const pair = `\`${ka} ${op} ${kb}\``;
      if (!near(fail, dFail)) problems.push(`fail template has no ${ka}/${kb} ${dFail === 0 ? 'equal' : '1 apart'} for ${pair}`);
      if (!near(pass, dPass)) problems.push(`pass template has no ${ka}/${kb} ${dPass === 0 ? 'equal' : '1 apart'} for ${pair}`);
    }
  }
  return problems.length === 0 ? undefined : problems.join('; ');
}

export function headerProblem(rego: string): string | undefined {
  const packages = [...rego.matchAll(/^package\s+(\S+)/gm)].map((m) => m[1]);
  if (packages.length !== 1 || packages[0] !== 'cdk_preflight') {
    return `must declare exactly one "package cdk_preflight" (got ${packages.join(', ') || 'none'})`;
  }
  const imports = [...rego.matchAll(/^import\s+(\S+)/gm)].map((m) => m[1]);
  if (imports.length !== 1 || imports[0] !== 'rego.v1') {
    return `must declare exactly one "import rego.v1" and no other import (got ${imports.join(', ') || 'none'})`;
  }
  return undefined;
}

/** モジュールがトップレベルで定義している名前（`violation` は全ルールが積む集合なので除く）。 */
export function topLevelNames(rego: string): Set<string> {
  const names = new Set<string>();
  for (const m of rego.matchAll(/^(?:default\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(|:=|=[^=]|if\b|contains\b)/gm)) {
    if (m[1] !== 'violation') names.add(m[1]);
  }
  return names;
}

/**
 * ルール間のトップレベル名の衝突。
 *
 * ルールはすべて `package cdk_preflight` なので、別々のモジュールに書いても名前空間は
 * 1 つ——同名のヘルパーは「増分定義」として黙って合流する（同じ名前の完全規則が
 * 違う値を返せば、テンプレート次第で全ルールが評価エラーで死ぬ）。結合するかどうかに
 * 関わらず危険なので、ここで機械的に弾く。共有したい定義は rules/_lib/ へ置けばよい。
 */
export function nameCollisions(modules: { name: string; rego: string }[]): string[] {
  const owners = new Map<string, string[]>();
  for (const m of modules) {
    for (const n of topLevelNames(m.rego)) {
      owners.set(n, [...owners.get(n) ?? [], m.name]);
    }
  }
  return [...owners.entries()]
    .filter(([, os]) => os.length > 1)
    .map(([n, os]) => `${n} is defined by ${os.join(' and ')}; move it to rules/_lib/ instead`);
}

export function collectRules(root: string): BundledRule[] {
  const rulesDir = path.join(root, 'rules');
  const out: BundledRule[] = [];
  for (const service of fs.readdirSync(rulesDir).sort()) {
    const sdir = path.join(rulesDir, service);
    if (!fs.statSync(sdir).isDirectory() || service.startsWith('_')) continue;
    for (const id of fs.readdirSync(sdir).sort()) {
      const rdir = path.join(sdir, id);
      if (!fs.statSync(rdir).isDirectory()) continue;
      const regoPath = path.join(rdir, 'rule.rego');
      const metaPath = path.join(rdir, 'meta.yaml');
      if (!fs.existsSync(regoPath)) throw new Error(`${rdir}: missing rule.rego`);
      if (!fs.existsSync(metaPath)) throw new Error(`${rdir}: missing meta.yaml`);
      const rego = fs.readFileSync(regoPath, 'utf8');
      const metaRaw = fs.readFileSync(metaPath, 'utf8');
      const meta = YAML.parse(metaRaw) as Meta;
      for (const f of ['fail.template.json', 'pass.template.json']) {
        const p = path.join(rdir, 'templates', f);
        if (!fs.existsSync(p)) throw new Error(`${id}: missing templates/${f}`);
        JSON.parse(fs.readFileSync(p, 'utf8')); // must be valid JSON
      }
      const tplFiles = fs.readdirSync(path.join(rdir, 'templates'));
      const regProblem = regressionProblem(meta.regressions, tplFiles);
      if (regProblem) throw new Error(`${id}: ${regProblem}`);
      for (const r of (meta.regressions ?? []) as Regression[]) {
        JSON.parse(fs.readFileSync(path.join(rdir, 'templates', regressionFile(r.issue)), 'utf8')); // must be valid JSON
      }
      if (meta.id !== id) throw new Error(`${rdir}: meta.id (${meta.id}) != directory name (${id})`);
      if (meta.service !== service) throw new Error(`${rdir}: meta.service (${meta.service}) != directory (${service})`);
      if (!SEVERITIES.includes(meta.severity)) throw new Error(`${id}: invalid severity ${meta.severity}`);
      if (!UPSTREAMS.includes(meta.upstream)) throw new Error(`${id}: invalid upstream ${meta.upstream}`);
      if (!meta.repro || !REPRO_METHODS.includes(meta.repro.method)) {
        throw new Error(`${id}: meta.repro.method must be one of ${REPRO_METHODS.join('/')}`);
      }
      const evProblem = evidenceProblem(meta.repro);
      if (evProblem) throw new Error(`${id}: ${evProblem}`);
      const exProblem = expectProblem(meta.repro, meta.addedOn, metaRaw);
      if (exProblem) throw new Error(`${id}: ${exProblem}`);
      const msProblem = monthlySkipProblem(meta.monthlySkip, metaRaw);
      if (msProblem) throw new Error(`${id}: ${msProblem}`);
      const vaProblem = variantProblem(meta.repro as any, tplFiles, metaRaw);
      if (vaProblem) throw new Error(`${id}: ${vaProblem}`);
      for (const n of failVariants(tplFiles)) {
        JSON.parse(fs.readFileSync(path.join(rdir, 'templates', `fail.${n}.template.json`), 'utf8')); // must be valid JSON
      }
      if (!meta.constraintSource) throw new Error(`${id}: meta.constraintSource (doc URL) is required`);
      if (!Array.isArray(meta.resourceTypes) || meta.resourceTypes.length === 0) {
        throw new Error(`${id}: meta.resourceTypes must be a non-empty list`);
      }
      if (!rego.includes(`"${id}"`)) throw new Error(`${id}: rule.rego must emit its own rule id`);
      const hdrProblem = headerProblem(rego);
      if (hdrProblem) throw new Error(`${id}: rule.rego ${hdrProblem}`);
      const sevProblem = severityProblem(id, meta.severity, rego);
      if (sevProblem) throw new Error(`${id}: ${sevProblem}`);
      const docProblem = docOnlyProblem(meta.repro, meta.severity);
      if (docProblem) throw new Error(`${id}: ${docProblem}`);
      const supProblem = supersededProblem(meta.upstream, meta.supersededBy);
      if (supProblem) throw new Error(`${id}: ${supProblem}`);
      out.push({
        id,
        service,
        severity: meta.severity,
        title: meta.title,
        upstream: meta.upstream,
        resourceTypes: meta.resourceTypes,
        ...(meta.fixtureRegion ? { fixtureRegion: meta.fixtureRegion } : {}),
        ...(meta.supersededBy ? {
          supersededBy: {
            engine: meta.supersededBy.engine,
            cdk: meta.supersededBy.cdk,
            engineRules: meta.supersededBy.engineRules,
          },
        } : {}),
        rego,
      });
    }
  }
  if (out.length === 0) throw new Error('no rules found under rules/');
  return out;
}

/** rules/_lib/*.rego: helpers shared by several rules. Retiring a rule never touches them. */
export function collectLibs(root: string): BundledLib[] {
  const dir = path.join(root, 'rules', '_lib');
  if (!fs.existsSync(dir)) return [];
  const libs = fs.readdirSync(dir).filter((f) => f.endsWith('.rego')).sort().map((f) => {
    const rego = fs.readFileSync(path.join(dir, f), 'utf8');
    const hdrProblem = headerProblem(rego);
    if (hdrProblem) throw new Error(`_lib/${f}: ${hdrProblem}`);
    if (rego.includes('violation contains')) throw new Error(`_lib/${f}: helper modules must not emit diagnostics`);
    return { name: `_lib/${f.replace(/\.rego$/, '')}`, rego };
  });
  return [...libs, { name: DEFAULTS_MODULE, rego: renderDefaultsModule(readDefaults(root)) }];
}

// ---- 省略時の値の台帳（rules/_defaults.yaml） -------------------------------------------
//
// 省略されたプロパティを「サービスがこの値として扱う」と読んでよいのは、出典があるときだけ。
// ルールは object.get の既定値にサービスの値を直書きせず（scripts/lint-rules.ts が禁止）、
// `_pf_default("<owner>", "<key>")` で台帳を引く。台帳に無ければ未定義なので、その判定ごと降りる。
// owner はルール id か _lib/<name>。サービスの既定値でなくても、計測（fail テンプレートの実機
// デプロイや、サービスの答えを固定したテスト）がその読みに依っているものはここに載せる。

export const DEFAULTS_MODULE = '_lib/_defaults';
const DEFAULT_BASES = ['deploy', 'docs', 'test'] as const;

export interface DeclaredDefault {
  readonly owner: string;
  readonly key: string;
  readonly value: unknown;
  readonly basis: string;
  readonly source: string;
}

export function readDefaults(root: string): DeclaredDefault[] {
  const file = path.join(root, 'rules', '_defaults.yaml');
  if (!fs.existsSync(file)) return [];
  const doc = YAML.parse(fs.readFileSync(file, 'utf8')) ?? {};
  const out: DeclaredDefault[] = [];
  for (const [owner, keys] of Object.entries<any>(doc)) {
    for (const [key, d] of Object.entries<any>(keys ?? {})) {
      const where = `rules/_defaults.yaml ${owner}.${key}`;
      if (!d || !('value' in d)) throw new Error(`${where}: value is required`);
      if (!DEFAULT_BASES.includes(d.basis)) throw new Error(`${where}: basis must be one of ${DEFAULT_BASES.join(', ')}`);
      if (typeof d.source !== 'string' || d.source.trim().length < 10) throw new Error(`${where}: source must say where the value comes from`);
      out.push({ owner, key, value: d.value, basis: d.basis, source: d.source });
    }
  }
  return out;
}

export function renderDefaultsModule(defaults: DeclaredDefault[]): string {
  const table: Record<string, Record<string, unknown>> = {};
  for (const d of defaults) (table[d.owner] ??= {})[d.key] = d.value;
  return [
    'package cdk_preflight',
    '',
    'import rego.v1',
    '',
    '# Generated from rules/_defaults.yaml by scripts/bundle-rules.ts.',
    `_pf_default_table := ${JSON.stringify(table, null, 2)}`,
    '',
    '_pf_default(owner, key) := _pf_default_table[owner][key]',
    '',
  ].join('\n');
}

/** `_pf_default("<owner>", "<key>")` の呼び出しと台帳の突き合わせ。 */
export function defaultsProblems(defaults: DeclaredDefault[], modules: { owner: string; rego: string }[]): string[] {
  const declared = new Set(defaults.map((d) => `${d.owner} ${d.key}`));
  const used = new Set<string>();
  const problems: string[] = [];
  for (const m of modules) {
    for (const call of m.rego.matchAll(/_pf_default\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)/g)) {
      const [, owner, key] = call;
      if (owner !== m.owner) problems.push(`${m.owner}: reads the default declared for ${owner}; declare its own under ${m.owner}`);
      if (!declared.has(`${owner} ${key}`)) problems.push(`${m.owner}: _pf_default("${owner}", "${key}") is not declared in rules/_defaults.yaml`);
      used.add(`${owner} ${key}`);
    }
  }
  for (const d of defaults) {
    if (!used.has(`${d.owner} ${d.key}`)) problems.push(`rules/_defaults.yaml: ${d.owner}.${d.key} is not read by any rule; delete it`);
  }
  return problems;
}

export function renderGenerated(rules: BundledRule[], libs: BundledLib[] = []): string {
  return [
    '// ~~ Generated by scripts/bundle-rules.ts from rules/**. Do not edit by hand.',
    '// ~~ Regenerate with: npx projen bundle-rules',
    '/* eslint-disable */',
    'export interface BundledRuleData {',
    '  readonly id: string;',
    '  readonly service: string;',
    '  readonly severity: string;',
    '  readonly title: string;',
    '  readonly upstream: string;',
    '  readonly resourceTypes: string[];',
    '  readonly fixtureRegion?: string;',
    '  /** The bundled engine blocks this rule\'s constraint by itself from `engine` on (bundled in aws-cdk-lib >= `cdk`). */',
    '  readonly supersededBy?: { readonly engine: string; readonly cdk: string; readonly engineRules: string[] };',
    '  readonly rego: string;',
    '}',
    '',
    `export const BUNDLED_RULES: BundledRuleData[] = ${JSON.stringify(rules, null, 2)};`,
    '',
    'export interface BundledLibData {',
    '  readonly name: string;',
    '  readonly rego: string;',
    '}',
    '',
    '/** Shared helper modules (rules/_lib). Always loaded before the rules. */',
    `export const BUNDLED_LIBS: BundledLibData[] = ${JSON.stringify(libs, null, 2)};`,
    '',
  ].join('\n');
}

/** retired は「どの aws-cdk-lib から要らなくなるか」まで書く（それ未満の利用者には今も効いている）。 */
function upstreamCell(r: BundledRule): string {
  if (!r.supersededBy) return r.upstream;
  return `retired: engine ${r.supersededBy.engineRules.join(', ')} covers it from aws-cdk-lib ${r.supersededBy.cdk}`;
}

export function renderDocs(rules: BundledRule[]): string {
  const rows = rules
    // タイトルの `|` はそのままだと表のセルを割り、Severity 以降の列がずれる
    .map((r) => `| \`${r.id}\` | ${r.resourceTypes.join('<br>')} | ${r.title.replace(/\|/g, '\\|')} | ${r.severity} | ${upstreamCell(r)} |`)
    .join('\n');
  return [
    '# Bundled rules',
    '',
    '<!-- Generated by scripts/bundle-rules.ts. Do not edit by hand. -->',
    '',
    '| Rule | Resource types | Constraint | Severity | Upstream status |',
    '|---|---|---|---|---|',
    rows,
    '',
  ].join('\n');
}

const SUPPORTED_START = '<!-- supported-resources:start -->';
const SUPPORTED_END = '<!-- supported-resources:end -->';

/**
 * README の「対応リソースタイプ」節。275 型あるので <details> で畳む。
 * AWS::<Service>::<Resource> の Service でまとめ、型ごとのルール数を添える。
 */
export function renderSupported(rules: BundledRule[]): string {
  const byService = new Map<string, Map<string, number>>();
  for (const rule of rules) {
    for (const type of rule.resourceTypes) {
      const parts = type.split('::');
      const [service, resource] = parts.length === 3 ? [parts[1], parts[2]] : ['(any resource type)', type];
      const types = byService.get(service) ?? new Map<string, number>();
      types.set(resource, (types.get(resource) ?? 0) + 1);
      byService.set(service, types);
    }
  }
  const services = [...byService.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  const typeCount = services.reduce((n, [, types]) => n + types.size, 0);
  const rows = services.map(([service, types]) => {
    const list = [...types.entries()]
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([resource, count]) => `\`${resource}\` (${count})`)
      .join(', ');
    return `| **${service}** | ${list} |`;
  });
  return [
    SUPPORTED_START,
    '<details>',
    `<summary><b>${typeCount} resource types across ${services.length} services</b> — click to expand</summary>`,
    '',
    'Resource names are relative to `AWS::<Service>::`; the number in parentheses is how many rules target that type.',
    '',
    '| Service | Resource types |',
    '|---|---|',
    ...rows,
    '',
    '</details>',
    SUPPORTED_END,
  ].join('\n');
}

function withSupported(readme: string, rules: BundledRule[]): string {
  const start = readme.indexOf(SUPPORTED_START);
  const end = readme.indexOf(SUPPORTED_END);
  if (start < 0 || end < 0) {
    throw new Error(`README.md is missing the ${SUPPORTED_START} / ${SUPPORTED_END} markers`);
  }
  return readme.slice(0, start) + renderSupported(rules) + readme.slice(end + SUPPORTED_END.length);
}

/** rules/ を読み、ルールどうしの整合（名前の衝突、省略時の値の宣言）まで確かめる。 */
function fromRulesDir(root: string): { rules: BundledRule[]; libs: BundledLib[] } {
  const rules = collectRules(root);
  const libs = collectLibs(root);
  const collisions = nameCollisions([
    ...rules.map((r) => ({ name: r.id, rego: r.rego })),
    ...libs.map((l) => ({ name: l.name, rego: l.rego })),
  ]);
  if (collisions.length > 0) throw new Error(`rego name collisions:\n  ${collisions.join('\n  ')}`);
  const undeclared = defaultsProblems(readDefaults(root), [
    ...rules.map((r) => ({ owner: r.id, rego: r.rego })),
    ...libs.filter((l) => l.name !== DEFAULTS_MODULE).map((l) => ({ owner: l.name, rego: l.rego })),
  ]);
  if (undeclared.length > 0) throw new Error(`rules/_defaults.yaml:\n  ${undeclared.join('\n  ')}`);
  return { rules, libs };
}

/**
 * rules/ の代わりに、別のリポジトリで 1 つのファイルにまとめたルールの束を読む。検証は束を作る側が
 * 済ませているので、ここでは読める形かどうかだけを見る。CloudFormation の型を 1 つも見ないルールは
 * テンプレートに対して鳴りようがないので載せない。
 */
export function readBundle(file: string): { rules: BundledRule[]; libs: BundledLib[] } {
  const b = JSON.parse(fs.readFileSync(file, 'utf8')) as { schemaVersion?: number; rules: BundledRule[]; libs: BundledLib[] };
  if (b.schemaVersion !== 1) throw new Error(`${file}: schemaVersion ${b.schemaVersion} is not supported (expected 1)`);
  const rules = b.rules.filter((r) => r.resourceTypes.some((t) => t === '*' || t.includes('::')));
  if (rules.length === 0) throw new Error(`${file}: no rules found`);
  return { rules, libs: b.libs };
}

if (require.main === module) {
  const root = path.join(__dirname, '..');
  // CDKPF_RULES_BUNDLE=<rules.json> を渡すと、rules/ ではなくその束から作る（生成物は同じになる）
  const bundle = process.env.CDKPF_RULES_BUNDLE;
  const { rules, libs } = bundle ? readBundle(bundle) : fromRulesDir(root);

  // 既定は src/rules.generated.ts だけ（gitignore 済みのビルド生成物）。--docs を付けたときだけ
  // コミット対象の docs/rules.md と README を書く。ルール追加 PR がこの 2 つを触らないので、
  // PR 同士が生成物で衝突しない。main では release の self-mutation が `bundle-docs` を回す。
  if (!process.argv.includes('--docs')) {
    fs.writeFileSync(path.join(root, 'src', 'rules.generated.ts'), renderGenerated(rules, libs));
    // eslint-disable-next-line no-console
    console.log(`bundled ${rules.length} rules -> src/rules.generated.ts`);
  } else {
    fs.mkdirSync(path.join(root, 'docs'), { recursive: true });
    fs.writeFileSync(path.join(root, 'docs', 'rules.md'), renderDocs(rules));
    const readme = path.join(root, 'README.md');
    fs.writeFileSync(readme, withSupported(fs.readFileSync(readme, 'utf8')
      .replace(/badge\/rules-\d+-/, `badge/rules-${rules.length}-`)
      .replace(/alt="\d+ bundled rules"/, `alt="${rules.length} bundled rules"`), rules));
    // eslint-disable-next-line no-console
    console.log(`bundled ${rules.length} rules -> docs/rules.md, README.md`);
  }
}
