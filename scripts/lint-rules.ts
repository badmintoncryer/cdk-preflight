/**
 * ルールの書き方の静的検査。「確信が持てないときは黙る」を書き手の記憶ではなく機械で守る。
 *
 * 誤検知の最大の原因は「省略された値を、ある値として読む」ことだった（#392 / #393 / #396 /
 * #402 / #403 / #405）。どれも AGENTS.md に罠として書かれていたのに、新しいルールで
 * 同じ形が書き直された。文章で覚えさせるのをやめ、危ない書き方そのものを落とす。
 *
 *   raw-to-number   to_number の直呼び。null を 0、真偽値を 0 / 1 にするので、省略や
 *                   AWS::NoValue が「0 が指定された」に化ける。rules/_lib/value.rego の
 *                   _pf_tonum / _pf_onum を使う。例外なし。
 *   inline-default  object.get の既定値に、サービスの値になりうるリテラルを書くこと
 *                   （"V1"、"GENEVE"、0、false、"" …）。省略を「その値が指定された」と
 *                   読む主張で、出典も実測も付かない。#403 は省略した PipelineType を "V1" と
 *                   読んでいた。例外なし。サービスが本当に既定値を埋めるなら、出典付きで
 *                   rules/_defaults.yaml に書き、`_pf_default("<owner>", "<key>")` で引く。
 *                   書かなければ省略は未定義のままで、ルールはその判定から降りる。
 *   absent-clause   「プロパティが無ければこの値」を返す関数節（`f(n) := "default" if absent(n, "Tenancy")`）。
 *                   object.get を通らないので inline-default をすり抜けるが、主張は同じ。#461 で
 *                   2 件が誤検知だった（Tenancy の省略は default ではない、Tier の省略はアカウントの
 *                   既定 Tier）。新しく書くなら rules/_defaults.yaml に出典付きで書いて _pf_default で引く。
 *                   2026-12-04 時点の既存分は rules/_absent-clause-baseline.txt に凍結（減らすだけ）。
 *   regex-class-interpolation
 *                   regex.* に直接渡す sprintf の [%s] / [%v]。差し込んだ文字列が 1 文字の集合になる。
 *                   pf-sfn-express-unsupported は "[%s](:2)?$" に ".waitForTaskToken" を差し込み、末尾が
 *                   e や k の Lambda ARN（function:translate）を .waitForTaskToken と読んでいた（2026-12-05、
 *                   疑い用コーパス）。接尾辞なら endswith、集合が本当に要るなら文字を直接書く。例外なし。
 *
 * 使い方: npx ts-node --transpile-only --project test/tsconfig.json scripts/lint-rules.ts
 *         （test/structure.test.ts からも同じ関数を呼ぶ）
 */
import * as fs from 'fs';
import * as path from 'path';

export type LintCheck = 'raw-to-number' | 'inline-default' | 'absent-clause' | 'regex-class-interpolation';

export interface LintFinding {
  readonly check: LintCheck;
  /** rules/ からの相対パス */
  readonly file: string;
  readonly line: number;
  readonly text: string;
}

/** 既定値として書いてよいもの: 不在の番兵、null、メッセージ用の表示名、走査用の空コンテナ。 */
function isSafeDefault(arg: string): boolean {
  const a = arg.trim();
  if (a === 'null' || a === '[]' || a === '{}') return true;
  const s = /^"((?:[^"\\]|\\.)*)"$/.exec(a);
  if (s) {
    const v = s[1];
    // "__pf_absent" などの番兵と、"<unnamed>" / "(unset)" のような表示用の名前
    return v.startsWith('__pf') || /^[<(].*[>)]$/.test(v);
  }
  // 変数や式（v.index など）は既定値の主張ではない
  return !/^(-?\d+(\.\d+)?|true|false)$/.test(a);
}

/**
 * 既定値が変数のとき、その変数が同じルール本体の中でリテラルに束縛されていれば、
 * リテラルを直接書いたのと同じ主張になる（`d := "V1"; object.get(x, "k", d)`）。
 * 呼び出しより前、直近のルール頭（行頭の識別子）までを探す。
 */
function boundToUnsafeLiteral(src: string, arg: string, at: number): boolean {
  const name = arg.trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return false;
  const before = src.slice(0, at);
  const heads = [...before.matchAll(/^[A-Za-z_]/gm)];
  const body = before.slice(heads.length ? heads[heads.length - 1].index! : 0);
  const re = new RegExp(`(?<![A-Za-z0-9_.])${name}\\s*:?=\\s*("(?:[^"\\\\]|\\\\.)*"|-?\\d+(?:\\.\\d+)?|true|false)(?![A-Za-z0-9_.])`, 'g');
  return [...body.matchAll(re)].some((b) => !isSafeDefault(b[1]));
}

/** コメントを空白に置き換える（文字列の中の # は残す）。行番号を保つ。 */
export function stripComments(src: string): string {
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

/** 文字列の中身を空白にする（呼び出し名の検索が文字列リテラルに反応しないように）。 */
function maskStrings(src: string): string {
  const out = [...src];
  let quote: string | null = null;
  for (let i = 0; i < out.length; i++) {
    const c = out[i];
    if (quote) {
      if (c === '\\' && quote === '"') {
        out[i] = ' ';
        if (i + 1 < out.length) out[++i] = ' ';
      } else if (c === quote) quote = null;
      else if (c !== '\n') out[i] = ' ';
      continue;
    }
    if (c === '"' || c === '`') quote = c;
  }
  return out.join('');
}

/** src[open] が '(' のとき、対応する ')' までのトップレベル引数を返す。 */
function callArgs(src: string, open: number): { args: string[]; end: number } | undefined {
  const args: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let start = open + 1;
  for (let i = open; i < src.length; i++) {
    const c = src[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === '`') quote = c;
    else if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      depth--;
      if (depth === 0) {
        args.push(src.slice(start, i));
        return { args, end: i };
      }
    } else if (c === ',' && depth === 1) {
      args.push(src.slice(start, i));
      start = i + 1;
    }
  }
  return undefined;
}

const lineOf = (src: string, idx: number) => src.slice(0, idx).split('\n').length;

/** 1 ファイル分の検査。file は表示用の相対パス。 */
export function lintRego(file: string, rego: string): LintFinding[] {
  const src = stripComments(rego);
  const lines = rego.split('\n');
  const out: LintFinding[] = [];
  const isValueLib = file === path.join('_lib', 'value.rego');
  for (const m of maskStrings(src).matchAll(/(?<![A-Za-z0-9_.])to_number\(/g)) {
    if (isValueLib) continue;
    const line = lineOf(src, m.index!);
    out.push({ check: 'raw-to-number', file, line, text: lines[line - 1].trim() });
  }
  for (const m of src.matchAll(/(?<![A-Za-z0-9_])object\.get\(/g)) {
    const call = callArgs(src, m.index! + m[0].length - 1);
    if (!call || call.args.length !== 3) continue;
    if (isSafeDefault(call.args[2]) && !boundToUnsafeLiteral(src, call.args[2], m.index!)) continue;
    const line = lineOf(src, m.index!);
    out.push({ check: 'inline-default', file, line, text: lines[line - 1].trim() });
  }
  for (const m of src.matchAll(/regex\.[a-z_]+\(\s*sprintf\(\s*("(?:[^"\\]|\\.)*"|`[^`]*`)/g)) {
    if (!/\[\^?%[sv]\]/.test(m[1])) continue;
    const line = lineOf(src, m.index!);
    out.push({ check: 'regex-class-interpolation', file, line, text: lines[line - 1].trim() });
  }
  out.push(...absentClauses(file, src, lines));
  return out;
}

/** 省略を調べる書き方（_absent / "__pf_absent" との比較 / == null / not _has）。 */
const ABSENCE = /_absent\w*\(|"__pf_absent"\)\s*==|==\s*null\b|\bnot\s+_pf_\w*has\(/;

/**
 * absent-clause: 省略を条件にリテラルを返す関数節。リテラルがプロパティのパス（"Properties.X"）や
 * 表示用の名前（"<...>" / "(...)"）なら値の主張ではないので除く。text は「関数名 リテラル」。
 */
function absentClauses(file: string, src: string, lines: string[]): LintFinding[] {
  const out: LintFinding[] = [];
  const srcLines = src.split('\n');
  srcLines.forEach((l, i) => {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)(\([^)]*\))?\s*:=\s*("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?|true|false)\s+if\b(.*)$/.exec(l);
    if (!m) return;
    const lit = m[3];
    if (/^"(Properties\.|<|\()/.test(lit)) return;
    let body = m[4];
    if (body.trim().endsWith('{')) {
      const b: string[] = [];
      for (let j = i + 1; j < srcLines.length && !srcLines[j].startsWith('}'); j++) b.push(srcLines[j]);
      body = b.join('\n');
    }
    if (!ABSENCE.test(body)) return;
    out.push({ check: 'absent-clause', file, line: i + 1, text: `${m[1]} ${lit}` });
  });
  void lines;
  return out;
}

/** rules/ の _absent-clause-baseline.txt: "<file> <関数名> <リテラル>" の集合。 */
export function readAbsentBaseline(file: string): Set<string> {
  if (!fs.existsSync(file)) return new Set();
  return new Set(fs.readFileSync(file, 'utf8').split('\n').map((l) => l.replace(/#.*$/, '').trim()).filter(Boolean));
}

const absentKey = (f: LintFinding) => `${f.file} ${f.text}`;

/** rules/ 以下の全 .rego を検査する。 */
export function lintRules(rulesDir: string): LintFinding[] {
  const out: LintFinding[] = [];
  const walk = (dir: string): void => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith('.rego')) out.push(...lintRego(path.relative(rulesDir, p), fs.readFileSync(p, 'utf8')));
    }
  };
  walk(rulesDir);
  return out;
}

export function countByFile(findings: LintFinding[]): Map<string, number> {
  const out = new Map<string, number>();
  for (const f of findings) out.set(`${f.check} ${f.file}`, (out.get(`${f.check} ${f.file}`) ?? 0) + 1);
  return out;
}

/**
 * raw-to-number と inline-default は見つかったものすべてが違反。absent-clause はベースライン
 * （既存分の凍結）に無いものと、もう無いのにベースラインに残っている行が違反。
 */
export function lintProblems(findings: LintFinding[], absentBaseline: Set<string> = new Set()): string[] {
  const absent = findings.filter((f) => f.check === 'absent-clause');
  const seen = new Set(absent.map(absentKey));
  const stale = [...absentBaseline].filter((k) => !seen.has(k))
    .map((k) => `rules/_absent-clause-baseline.txt: "${k}" no longer exists; delete the line`);
  return findings.filter((f) => f.check !== 'absent-clause' || !absentBaseline.has(absentKey(f))).map((f) => f.check === 'absent-clause'
    ? `${f.file}:${f.line}: ${f.text.split(' ')[0]} returns ${f.text.split(' ').slice(1).join(' ')} when the property is omitted. `
      + 'That reads "the user left it out" as "the user chose this" (#454, #461). Declare the service default with its source in '
      + 'rules/_defaults.yaml and return _pf_default("<owner>", "<key>"), or leave the omission undefined.'
    : f.check === 'regex-class-interpolation'
    ? `${f.file}:${f.line}: a pattern built with sprintf puts %s / %v inside [...], which makes the inserted string a set of single characters `
      + `(${f.text}). Match a suffix with endswith, or write the character class out.`
    : f.check === 'raw-to-number'
    ? `${f.file}:${f.line}: to_number is not allowed in rules; use _pf_tonum(v) or _pf_onum(obj, key) from rules/_lib/value.rego (${f.text})`
    : `${f.file}:${f.line}: inline object.get default (${f.text}). An omitted property stays undefined, so the rule does not judge it. `
      + 'If the service really fills in a value, declare it with its source in rules/_defaults.yaml and read it with '
      + '_pf_default("<owner>", "<key>"); for a comparison that is false on omission use _pf_oval(obj, key); '
      + 'for an absence marker use a "__pf..." sentinel.').concat(stale);
}

if (require.main === module) {
  const root = path.join(__dirname, '..', 'rules');
  const findings = lintRules(root);
  const problems = lintProblems(findings, readAbsentBaseline(path.join(root, '_absent-clause-baseline.txt')));
  for (const p of problems) console.log(p);
  const byCheck = countByFile(findings);
  const totals = new Map<string, number>();
  for (const [k, n] of byCheck) totals.set(k.split(' ')[0], (totals.get(k.split(' ')[0]) ?? 0) + n);
  console.log(`-- ${[...totals].map(([k, n]) => `${k}: ${n}`).join(', ') || 'no findings'}; ${problems.length} problem(s)`);
  process.exitCode = problems.length ? 1 : 0;
}
