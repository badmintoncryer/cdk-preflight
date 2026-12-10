/**
 * ルールの発火可能性（satisfiability）の検知。いわゆる dead rule —— 条件が構造的に
 * 矛盾していて、どんなテンプレートでも絶対に発火しない violation ブロック —— を探す。
 *
 * 各 violation ブロック（同一ファイル内ヘルパーは選択肢に展開する）から、モデル化できる
 * 形の条件だけを抜き出して Z3 に渡し、全ての選択肢が UNSAT のときだけ DEAD とする。
 * SAT は「モデル化できた部分に矛盾がない」であって完全な証明ではない（過大近似）:
 * テーブル参照（_pf_s3lib_rank 等）は自由変数として扱い、モデル化できない行
 * （sprintf など）は無視して ignored_lines に数える。式を 1 つも
 * 符号化できず「構成により充足可能」とも証明できないブロックは SAT と
 * 偽らず UNKNOWN に倒す（制約として数えられても符号化に失敗する行が
 * あるため、基準は制約数ではなく、式数＋構成により充足可能な制約数）。
 * 文字列述語（contains / startswith / endswith、相手は文字列リテラル）と
 * regex.match は Z3 の文字列理論・正規表現で写す（詳細は下記）。オペランドの
 * 文字列変数は resolve() 等が返す「ユーザーの書いたリテラル」を抽象化したもので、
 * 全文字列にわたって量化する点は等値制約の場合と同じ抽象である。
 *
 * 抜き出す条件の形:
 *   resolve(V, "Properties....") == / != リテラル、_pf_oval(obj, "Key")、object.get の
 *   "__pf_absent" による存在/不在、集合所属（in {...}）とその否定
 *   （not X in {...} / not <集合定数>[X] は ≠ の連言として正確に写す）、
 *   _pf_tonum 経由の線形数値比較、
 *   変数同士の等値。not helper(...) はヘルパーが存在チェックの選言だけの場合に限り
 *   「全キーの不在」として扱う。_lib の値読みヘルパーは、定義の形が
 *   検証できたものだけ名前で写す: 2 引数の _pf_*_lit(V, "P")
 *   （_pf_lit / _pf_s3xlib_lit / _pf_docdb_lit / _pf_iotlib_lit /
 *   _pf_nfwlib_lit / _pf_waflib_lit: いずれも resolve(V, "P") を確定文字列に
 *   限る同形の定義）は resolve() と同じ value オペランド、_pf_num(V, "P") は
 *   その数値読み、_pf_onum(o, "K") は object.get(o, "K") の数値読み、
 *   *_oget / *_get(o, "K")（object.get の "__pf_absent" イディオムと同形）は
 *   _pf_oval と同じ value オペランド、*_get(name, "K")（*_props(name) 経由）は
 *   resolve(name, "Properties.K") と同じ value オペランドとして写す。リテラル取り出しヘルパー
 *   （_pf_s3lib_lit(EXPR) / _pf_s3xlib_lit(V, "P") / _pf_lit(V, "P")) は、
 *   中身の値そのものを表す value オペランドとして写す: 実物は「解決した値が
 *   ユーザーの書いたリテラル文字列である場合に限りその値自体を返す」恒等関数で、
 *   テンプレートの論理 ID である文字列を除くガードが付くが、論理 ID は有限個の
 *   文字列に過ぎず、スキャナの resolve() オペランドは元々「書かれたリテラル」を
 *   抽象化しているため、その除外はモデル化した制約の充足可能性を変えない
 *   （モデルは実物より広い側 = 過大近似に倒れる）。中身が value オペランドに
 *   写せない形（sprintf で組み立てたパス等）は従来通り無視する。
 *   文字列述語 contains / startswith / endswith（相手は文字列リテラル、否定形を含む）は
 *   Z3 の str.contains / str.prefixof / str.suffixof でそのまま写す。regex.match は
 *   RE2 の部分集合（リテラル文字、文字クラスとその否定、`.`、量指定子 * + ? {n,m}、
 *   グループ、選択、先頭 ^ / 末尾 $ アンカー）だけを Z3 の正規表現に翻訳し、
 *   regex.match の検索意味論（アンカーが無い側は任意文字列で前後を埋める）まで再現する。
 *   RE2 の `.` は改行以外の 1 文字、否定クラスは改行を含む 1 文字として写す（Z3 の
 *   AllChar と補集合の積）。部分集合に収まらないパターン（\b、後方参照、POSIX クラス、
 *   非 BMP 文字など）は翻訳せず従来通り無視する。文字列述語・regex には enum 照合を
 *   適用しない: 文字列の形を判定する条件は、スキーマ enum の外側の値こそ判定対象で
 *   あり、enum を前提に否定条件と組み合わせると「enum 外の値で発火する」ルールを
 *   誤って DEAD と判定しかねないため（プロパティ存在チェックと presence の扱いは
 *   等値の場合と同じ）。
 *   split(SRC, "sep")（sep は空でない文字列リテラル、またはリテラルに束縛された
 *   変数）は、定数インデックスの要素参照（parts[N] / split(...)[N]）と
 *   count(parts) に限り写す: 使われる最大のインデックス K について
 *   「SRC = e0 + sep + ... + eK、またはそれに sep + 残りが続く」「各 ei は
 *   sep を含まない」という分解を課す。これは split の最初の K+1 要素への
 *   正確な射影であり（要素参照は要素が存在しないと未定義になるため、
 *   インデックス K の使用はちょうど「要素が K+1 個以上あり、最初が
 *   e0..eK」を意味する）、count が同時に使われる場合は残りの有無と
 *   count 変数を結ぶ（残り無し: count = K+1、残り有り: count >= K+2）。
 *   インデックスが定数でない形（parts[count(parts)-1] 等）、要素の反復
 *   （some x in parts）、空の区切り文字は写さず従来通り無視する。
 *   lower(EXPR) は ASCII の大文字→小文字の置換（replaceAll の連鎖）として
 *   写す。これは ASCII 入力では Go の strings.ToLower と一致する正確な
 *   写像だが、非 ASCII の大文字は実物が折る文字でもモデルでは恒等のまま
 *   になるため、lower の像は実物より広い側（過大近似）に倒れる。ただし
 *   lower の入力が非 ASCII リテラルで直接縛られている代替案では、その
 *   相互作用で誤った UNSAT になり得るため、その場合だけ lower 由来の
 *   制約を落として無視側に戻す（dropRiskyLower）。リテラル入力の lower は
 *   ASCII の場合のみその場で畳む。
 *   resolve(V, sprintf("fmt", [リテラル...])) は、書式が %v / %s / %d / %%
 *   だけで引数が全てリテラルの場合に限り、パス文字列を評価して通常の
 *   resolve として写す。count(EXPR) は、引数が split の場合は上記の
 *   分解と結び、それ以外は引数式の文字列をキーにした自由な数値変数として
 *   写す（同じ count 式は同じ変数を共有するので、== 0 と >= 1 のような
 *   矛盾は検出できる。値そのものの下限等は課さない従来通りの扱い）。
 *   判定は2段構えにする: split / lower 由来でない制約だけの base モデルが
 *   決着する場合はそれを採用し、全モデルは base が空か未決着の場合にだけ
 *   引く。base の SAT は通常の過大近似の SAT であり、base の UNSAT は
 *   全体の UNSAT を含意するので、どちらの決着も sound。一方で文字列
 *   ソルバは変換の重い制約集合（replaceAll の連鎖や split の分解）で
 *   タイムアウトし得るため、この段構えがないと、以前は SAT だった
 *   ルールが変換制約の追加だけで UNKNOWN に悪化しかねない。
 *   enum 照合と resolve() パスの先頭セグメントの存在
 *   チェックにはプロバイダスキーマのスナップショット（scripts/satisfiability-enums.json、
 *   出典は同ファイルの source 欄）を使うが、**リソースタイプ別**に適用する:
 *   対象変数がどのタイプの資源を指すかは、その選択肢自身の行にある
 *   resources_of_type 束縛から選択肢ごとに決め、決められない場合やその
 *   タイプのスキーマがスナップショットに無い場合は、存在しないと断定せず
 *   チェック自体を付けずに notes に記録する（保守側）。かつて Bucket の
 *   スキーマを全ルールに適用して DirectoryBucket の DataRedundancy を
 *   「存在しない」と誤判定した反省による。タイプ帰属の詳細（ルール単位で
 *   引かない理由、単一タイプでの推定をしない理由）は varTypesOf の
 *   コメントを参照。
 *
 *   ただし enum の値集合は**制約として課さない**。かつては「値は enum の
 *   いずれか」という制約を課していたが、それは unsound だと判明した:
 *   テンプレートには enum 外のリテラルを書け、ルールは synth 時にその値で
 *   発火する（enum はデプロイ側の制約であってテンプレート内容の制約では
 *   ない）。実例: pf-s3-website-protocol-enum は Protocol が {"http","https"}
 *   の外にあるときに発火するルールで、実デプロイでも "HTTP" で発火が確認
 *   されているが、enum 制約を課すと「enum 内の値しか取り得ない × enum 外を
 *   要求」で UNSAT になり誤って DEAD と判定された。enum が効くのは
 *   プロパティ**名**の存在チェックまでで、値については、比較相手のリテラルが
 *   enum の外にあることを notes に残すだけにする（その場合ルールは
 *   スキーマ不正な値でのみ発火するが、それは矛盾ではない）。
 *
 *   satisfiability-scan              既定の対象（rules/s3 の pf-s3-lifecycle-*）を走査。
 *                                    報告のみで exit は常に 0（Z3 を初期化できない環境でも 0）
 *   satisfiability-scan --samples    同梱サンプル（scripts/satisfiability-samples/）も対象に足す
 *   satisfiability-scan --scan <dir> --glob <pat> [--scan ... --glob ...]
 *                                    対象を差し替える（--scan と --glob は組で繰り返す）
 *   satisfiability-scan --self-test  正解検証: ライフサイクル系 17 件は DEAD 0 件
 *                                    （SAT 17 / UNKNOWN 0）で、合成 dead サンプルは
 *                                    全件 DEAD、合成 live サンプルは全件 SAT で
 *                                    なければならない。こちらは検証なので失敗したら exit 1
 *
 * Z3 は npm の z3-solver（WASM、devDependency）を使う。init() が非同期なので
 * エントリポイント全体を async にしてある。
 * 出力: bench/out/satisfiability.jsonl（1 ルール 1 行、--out で変更可）。
 */
import * as fs from 'fs';
import * as path from 'path';
import { init } from 'z3-solver';
import type { Arith, Bool, Context, Expr, Re, Seq } from 'z3-solver';

type Z3Ctx = Context<'main'>;
export type BoolExpr = Bool<'main'>;
type ArithExpr = Arith<'main'>;
type StrExpr = Expr<'main'>;
type SeqExpr = Seq<'main'>;
type ReExpr = Re<'main'>;

// Z3 の初期化は非同期（WASM）。main() で一度だけ初期化してここに入れる。
// 初期化できなかった環境では null のままにし、報告系を落とさない（redundancy-scan が
// エンジンを解決できないときに exit 0 する作法と同じ）。
let Z3: Z3Ctx | null = null;

/** Z3 を初期化する（crossrule-scan と共有）。成功したら true。 */
export async function initZ3(): Promise<boolean> {
  if (Z3 !== null) return true;
  try {
    const { Context } = await init();
    Z3 = Context('main');
  } catch {
    Z3 = null;
  }
  return Z3 !== null;
}

/** 初期化済みの Z3 コンテキストを返す（crossrule-scan 用）。 */
export function z3(): Z3Ctx {
  if (Z3 === null) throw new Error('z3-solver is not initialised');
  return Z3;
}

const HERE = __dirname;
const ABSENT = '__pf_absent';

// Z3 の 1 回の check() の上限。文字列・正規表現の判定は稀に重くなるため、
// 打ち切られた場合は check() が unknown を返し、その alternative は UNKNOWN に
// 倒れる（理由は notes に残る）。通常の判定は 1 秒未満で終わる。
export const SOLVER_TIMEOUT_MS = 10_000;

// ------------------------------------------------------- schema snapshot ---
/** 1 リソースタイプ分のプロバイダスキーマ抜粋。 */
export interface TypeSchema {
  readonly topProps: Set<string>;
  readonly enumsByPath: Map<string, string[]>;
  readonly enumsByLeaf: Map<string, string[]>;
}

export interface SchemaSnapshot {
  readonly schemas: Map<string, TypeSchema>;
  readonly source: string;
}

export function loadSchemas(): SchemaSnapshot {
  const snap = path.join(HERE, 'satisfiability-enums.json');
  const data = JSON.parse(fs.readFileSync(snap, 'utf8')) as {
    schemas: Record<string, {
      properties: string[];
      enums_by_path: Record<string, string[]>;
      enums_by_property: Record<string, string[]>;
    }>;
    source: string;
  };
  const schemas = new Map<string, TypeSchema>();
  for (const [type, s] of Object.entries(data.schemas)) {
    schemas.set(type, {
      topProps: new Set(s.properties),
      enumsByPath: new Map(Object.entries(s.enums_by_path)),
      enumsByLeaf: new Map(Object.entries(s.enums_by_property)),
    });
  }
  return { schemas, source: data.source };
}

/**
 * 変数 -> リソースタイプの対応は、選択肢（alternatives）ごとに、その
 * 選択肢自身の行にある `x in resources_of_type("T")` 束縛から引く。
 * ルール単位で引いてはいけない: Rego の変数スコープはブロック単位で、
 * 同じ変数名が別のブロックでは別のタイプを指すことがある（実例:
 * pf-wafv2-association-resource-arn は x を LoadBalancer と Stage の
 * 両方に使い、ルール単位の対応では後者が前者を上書きして、LoadBalancer
 * の Properties.Type を Stage のスキーマで「存在しない」と誤判定した）。
 * また、ルールの対象タイプが 1 つでも、それで変数のタイプを推定しては
 * いけない: 参照先の別リソースの ID が _lib ヘルパー経由で変数に入る
 * クロスリソースルールでは、その推定が相手側リソースにまで及んでしまう
 * （実例: pf-elbv2-lb-sg-vpc-match の sg は SecurityGroup の ID だが、
 * meta の単一タイプ LoadBalancer で推定され、VpcId が「存在しない」と
 * 誤判定されて DEAD になった。ルール自体は実デプロイ証拠付き）。
 * 選択肢の中に束縛が見えない変数（_lib 内で束縛される変数など）は
 * タイプ不明として扱い、存在チェックも enum 照合も付けず notes に残す。
 * 1 つの選択肢の中で同じ変数が複数のタイプに束縛される場合も同様に
 * タイプ不明に倒す。
 */
export function varTypesOf(body: string[]): Map<string, string> {
  const types = new Map<string, string>();
  const conflicted = new Set<string>();
  for (const line of body) {
    for (const m of line.matchAll(/(\w+)\s+in\s+resources_of_type\("([^"]+)"\)/g)) {
      const prev = types.get(m[1]);
      if (prev !== undefined && prev !== m[2]) conflicted.add(m[1]);
      else types.set(m[1], m[2]);
    }
  }
  for (const v of conflicted) types.delete(v);
  return types;
}

// ------------------------------------------------------------- rego parse ----
export type Literal =
  | { readonly t: 'str'; readonly v: string }
  | { readonly t: 'bool'; readonly v: boolean }
  | { readonly t: 'int'; readonly v: number }
  | { readonly t: 'null'; readonly v: null };

function eqLiteral(a: Literal | null, b: Literal | null): boolean {
  return a !== null && b !== null && a.t === b.t && a.v === b.v;
}

function valueToLiteral(v: Literal['v']): Literal | null {
  if (typeof v === 'string') return { t: 'str', v };
  if (typeof v === 'boolean') return { t: 'bool', v };
  if (typeof v === 'number' && Number.isInteger(v)) return { t: 'int', v };
  if (v === null) return { t: 'null', v: null };
  return null;
}

function stripComments(text: string): string {
  const outLines: string[] = [];
  for (const line of text.split('\n')) {
    const buf: string[] = [];
    let inStr = false;
    let i = 0;
    while (i < line.length) {
      const c = line[i];
      if (inStr) {
        buf.push(c);
        if (c === '\\' && i + 1 < line.length) {
          buf.push(line[i + 1]);
          i += 2;
          continue;
        }
        if (c === '"') inStr = false;
      } else {
        if (c === '"') {
          inStr = true;
          buf.push(c);
        } else if (c === '#') {
          break;
        } else {
          buf.push(c);
        }
      }
      i += 1;
    }
    outLines.push(buf.join(''));
  }
  return outLines.join('\n');
}

function parseLiteral(tok: string): Literal | null {
  const t = tok.trim();
  if (t.startsWith('"') && t.endsWith('"')) {
    try {
      return { t: 'str', v: JSON.parse(t) as string };
    } catch {
      return null;
    }
  }
  // rego raw string (backtick): no escape processing
  if (t.startsWith('`') && t.endsWith('`') && t.length >= 2) {
    return { t: 'str', v: t.slice(1, -1) };
  }
  if (t === 'true') return { t: 'bool', v: true };
  if (t === 'false') return { t: 'bool', v: false };
  if (t === 'null') return { t: 'null', v: null };
  if (/^-?\d+$/.test(t)) return { t: 'int', v: parseInt(t, 10) };
  return null;
}

function splitTop(s: string, sep = ','): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inStr = false;
  const buf: string[] = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (inStr) {
      buf.push(c);
      if (c === '\\' && i + 1 < s.length) {
        buf.push(s[i + 1]);
        i += 2;
        continue;
      }
      if (c === '"') inStr = false;
    } else {
      if (c === '"') {
        inStr = true;
        buf.push(c);
      } else if ('([{'.includes(c)) {
        depth += 1;
        buf.push(c);
      } else if (')]}'.includes(c)) {
        depth -= 1;
        buf.push(c);
      } else if (c === sep && depth === 0) {
        parts.push(buf.join(''));
        buf.length = 0;
      } else {
        buf.push(c);
      }
    }
    i += 1;
  }
  if (buf.length) parts.push(buf.join(''));
  return parts.map((p) => p.trim()).filter((p) => p.length > 0);
}

/** Index of the ')' matching the '(' at openIdx, or -1. Aware of "..." and `...` strings. */
function scanParen(s: string, openIdx: number): number {
  let depth = 0;
  let inStr = false;
  let inRaw = false;
  for (let i = openIdx; i < s.length; i++) {
    const c = s[i];
    if (inStr) {
      if (c === '\\') i += 1;
      else if (c === '"') inStr = false;
    } else if (inRaw) {
      if (c === '`') inRaw = false;
    } else if (c === '"') {
      inStr = true;
    } else if (c === '`') {
      inRaw = true;
    } else if (c === '(' || c === '[' || c === '{') {
      depth += 1;
    } else if (c === ')' || c === ']' || c === '}') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/** If expr is exactly `fname(a, b, ...)`, return the top-level argument texts, else null. */
function parseCallArgs(exprRaw: string, fname: string): string[] | null {
  const expr = exprRaw.trim();
  if (!expr.startsWith(`${fname}(`)) return null;
  const close = scanParen(expr, fname.length);
  if (close !== expr.length - 1) return null;
  const inner = expr.slice(fname.length + 1, close);
  return inner.trim() === '' ? [] : splitTop(inner);
}

/** If expr ends with a constant `[N]` index, return the indexed expression and N. */
function parseTrailingIndex(exprRaw: string): { arr: string; index: number } | null {
  const expr = exprRaw.trim();
  const m = /\[(\d+)\]\s*$/.exec(expr);
  if (!m) return null;
  const arr = expr.slice(0, m.index).trim();
  if (!arr) return null;
  return { arr, index: parseInt(m[1], 10) };
}

function isAscii(s: string): boolean {
  return /^[\x00-\x7F]*$/.test(s);
}

/**
 * Evaluate sprintf("fmt", [literal, ...]) when every argument is a literal
 * and the format uses only %v / %s / %d / %%. Anything else returns null
 * (the caller leaves the expression unmodelled). %v on a string is the
 * string itself, matching Go's fmt as used by Rego's sprintf.
 */
function evalSprintfText(text: string): string | null {
  const args = parseCallArgs(text, 'sprintf');
  if (!args || args.length !== 2) return null;
  const fmt = parseLiteral(args[0]);
  if (!fmt || fmt.t !== 'str') return null;
  const arrText = args[1].trim();
  if (!arrText.startsWith('[') || !arrText.endsWith(']')) return null;
  const inner = arrText.slice(1, -1).trim();
  const vals: Literal[] = [];
  if (inner !== '') {
    for (const t of splitTop(inner)) {
      const lit = parseLiteral(t);
      if (!lit) return null;
      vals.push(lit);
    }
  }
  let out = '';
  let ai = 0;
  const f = fmt.v;
  for (let i = 0; i < f.length; i++) {
    if (f[i] !== '%') {
      out += f[i];
      continue;
    }
    const verb = f[i + 1];
    if (verb === '%') {
      out += '%';
      i += 1;
      continue;
    }
    if (verb !== 'v' && verb !== 's' && verb !== 'd') return null;
    if (ai >= vals.length) return null;
    const a = vals[ai];
    ai += 1;
    if (verb === 'd') {
      if (a.t !== 'int') return null;
      out += String(a.v);
    } else if (verb === 's') {
      if (a.t !== 'str') return null;
      out += a.v;
    } else {
      if (a.t === 'str') out += a.v;
      else if (a.t === 'int') out += String(a.v);
      else if (a.t === 'bool') out += a.v ? 'true' : 'false';
      else out += 'null';
    }
    i += 1;
  }
  if (ai !== vals.length) return null;
  return out;
}

export interface Block {
  readonly name: string; // 'violation' or helper name
  readonly params: string[]; // formal params (helpers)
  readonly body: string[]; // statement lines
}

export function parseRego(text: string): { blocks: Block[]; setConsts: Map<string, Literal['v'][]> } {
  const lines = stripComments(text).split('\n');
  const blocks: Block[] = [];
  const setConsts = new Map<string, Literal['v'][]>();
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    // set constant:  NAME := { "a", "b", ... }   (possibly multi-line)
    const m = /^(_pf_\w+)\s*:=\s*\{(.*)$/.exec(line);
    if (m && !line.includes('if {')) {
      const name = m[1];
      let rest = m[2];
      while (!rest.includes('}') && i + 1 < lines.length) {
        i += 1;
        rest += '\n' + lines[i];
      }
      const inner = rest.slice(0, rest.lastIndexOf('}'));
      const vals: Literal['v'][] = [];
      for (const t of splitTop(inner)) {
        const lit = parseLiteral(t);
        if (lit) vals.push(lit.v);
      }
      setConsts.set(name, vals);
      i += 1;
      continue;
    }
    // block header: ends with `if {`, may span lines (violation headers)
    if (/\bif\s*\{\s*$/.test(line) && !line.startsWith(' ') && !line.startsWith('\t')) {
      const header = line;
      const hm = /^(violation)\b/.exec(header) ?? /^(_pf_\w+)\s*\(([^)]*)\)/.exec(header) ?? /^(_pf_\w+)\b/.exec(header);
      const name = hm ? hm[1] : '?';
      let params: string[] = [];
      if (hm && hm[2]) params = hm[2].split(',').map((p) => p.trim());
      const body: string[] = [];
      i += 1;
      while (i < lines.length && lines[i].trim() !== '}') {
        if (lines[i].trim()) body.push(lines[i].trim());
        i += 1;
      }
      blocks.push({ name, params, body });
      i += 1;
      continue;
    }
    // multi-line violation header (starts at col 0 with 'violation')
    if (line.startsWith('violation')) {
      const headerLines = [line];
      while (!/\bif\s*\{\s*$/.test(headerLines[headerLines.length - 1]) && i + 1 < lines.length) {
        i += 1;
        headerLines.push(lines[i]);
      }
      const body: string[] = [];
      i += 1;
      while (i < lines.length && lines[i].trim() !== '}') {
        if (lines[i].trim()) body.push(lines[i].trim());
        i += 1;
      }
      blocks.push({ name: 'violation', params: [], body });
      i += 1;
      continue;
    }
    i += 1;
  }
  return { blocks, setConsts };
}

// ------------------------------------------------------- substitution --------
function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function substOutsideStrings(line: string, mapping: Map<string, string>): string {
  const parts = line.split(/("(?:[^"\\]|\\.)*")/);
  for (let idx = 0; idx < parts.length; idx++) {
    if (idx % 2 === 0) {
      // outside string literal
      let part = parts[idx];
      for (const [k, v] of mapping) {
        part = part.replace(new RegExp(`\\b${escapeRegExp(k)}\\b`, 'g'), () => v);
      }
      parts[idx] = part;
    }
  }
  return parts.join('');
}

// --------------------------------------------------------- alternatives ------
const MAX_ALT = 32;

function someIn(line: string, setConsts: Map<string, Literal['v'][]>): { varName: string; elems: string[][] } | null {
  const m = /^some\s+(\w+)\s+in\s+(.+)$/.exec(line);
  if (!m) return null;
  const varName = m[1];
  const coll = m[2].trim();
  if (setConsts.has(coll)) {
    return { varName, elems: setConsts.get(coll)!.map((v) => [`"${String(v)}"`]) };
  }
  if (coll.startsWith('[[') && coll.endsWith(']]')) {
    const pairs: string[][] = [];
    for (const item of splitTop(coll.slice(1, -1))) {
      pairs.push(splitTop(item.slice(1, -1)));
    }
    return { varName, elems: pairs };
  }
  if (coll.startsWith('[') && coll.endsWith(']')) {
    return { varName, elems: splitTop(coll.slice(1, -1)).map((t) => [t]) };
  }
  if (coll.startsWith('{') && coll.endsWith('}')) {
    return { varName, elems: splitTop(coll.slice(1, -1)).map((t) => [t]) };
  }
  return null;
}

/**
 * Expand `some x in [...]`, helper calls and (limited) negated helpers
 * into a list of alternative bodies. Returns (alternatives, notes).
 */
export function expandAlternatives(
  body: string[],
  helpers: Map<string, Block[]>,
  setConsts: Map<string, Literal['v'][]>,
): { alts: string[][]; notes: string[] } {
  const notes: string[] = [];
  let alts: string[][] = [[...body]];

  let changed = true;
  let rounds = 0;
  while (changed && rounds < 12) {
    changed = false;
    rounds += 1;
    const newAlts: string[][] = [];
    for (const alt of alts) {
      let expanded = false;
      for (let idx = 0; idx < alt.length; idx++) {
        const line = alt[idx];
        const si = someIn(line, setConsts);
        if (si) {
          const { varName, elems } = si;
          for (const elem of elems) {
            const mapping = new Map<string, string>([[varName, elem[0]]]);
            if (elem.length > 1) {
              mapping.set(`${varName}[0]`, elem[0]);
              mapping.set(`${varName}[1]`, elem[1]);
            }
            const newBody: string[] = [];
            for (let j = 0; j < alt.length; j++) {
              if (j === idx) continue;
              let nl = alt[j];
              for (const [k, v] of mapping) {
                if (k.includes('[')) {
                  nl = nl
                    .split(`${varName}[0]`).join(elem[0])
                    .split(`${varName}[1]`).join(elem[1]);
                } else {
                  nl = substOutsideStrings(nl, new Map([[varName, v]]));
                }
              }
              newBody.push(nl);
            }
            newAlts.push(newBody);
          }
          expanded = true;
          changed = true;
          break;
        }
        // positive helper call: whole line `_pf_name(args)`
        const hm = /^(_pf_\w+)\((.*)\)$/.exec(line);
        if (hm && helpers.has(hm[1])) {
          const fname = hm[1];
          const args = splitTop(hm[2]);
          for (const defn of helpers.get(fname)!) {
            const mapping = new Map<string, string>();
            defn.params.forEach((p, pi) => mapping.set(p, args[pi]));
            const newBody = [
              ...alt.slice(0, idx),
              ...defn.body.map((l) => substOutsideStrings(l, mapping)),
              ...alt.slice(idx + 1),
            ];
            newAlts.push(newBody);
          }
          expanded = true;
          changed = true;
          break;
        }
        // negated helper call: `not _pf_name(args)`
        const nm = /^not\s+(_pf_\w+)\((.*)\)$/.exec(line);
        if (nm && helpers.has(nm[1])) {
          const fname = nm[1];
          const args = splitTop(nm[2]);
          const subAlts: string[][] = [];
          for (const defn of helpers.get(fname)!) {
            const mapping = new Map<string, string>();
            defn.params.forEach((p, pi) => mapping.set(p, args[pi]));
            subAlts.push(defn.body.map((l) => substOutsideStrings(l, mapping)));
          }
          // expand `some k in ...` inside helper first
          const subExpanded = expandAlternativesFlat(subAlts, setConsts);
          const atoms: [string, string][] = [];
          let ok = true;
          for (const sa of subExpanded) {
            const pres = presenceAtoms(sa);
            if (pres === null || pres.length !== 1) {
              ok = false;
              break;
            }
            atoms.push(pres[0]);
          }
          if (ok) {
            const negLines = atoms.map(([o, k]) => `object.get(${o}, "${k}", "${ABSENT}") == "${ABSENT}"`);
            newAlts.push([...alt.slice(0, idx), ...negLines, ...alt.slice(idx + 1)]);
            notes.push(`negated helper ${fname}: modelled as absence of all its presence atoms`);
          } else {
            notes.push(`negated helper ${fname}: NOT modelled (helper is not a pure presence disjunction)`);
            newAlts.push([...alt.slice(0, idx), ...alt.slice(idx + 1)]);
          }
          expanded = true;
          changed = true;
          break;
        }
      }
      if (!expanded) newAlts.push(alt);
      if (newAlts.length > MAX_ALT) {
        notes.push(`alternatives truncated at ${MAX_ALT}`);
        return { alts: newAlts.slice(0, MAX_ALT), notes };
      }
    }
    alts = newAlts;
  }
  return { alts, notes };
}

/** Only `some x in ...` expansion (used for negated helpers). */
function expandAlternativesFlat(altsIn: string[][], setConsts: Map<string, Literal['v'][]>): string[][] {
  const out: string[][] = [];
  for (const alt of altsIn) {
    let cur: string[][] = [alt];
    for (let round = 0; round < 6; round++) {
      const nxt: string[][] = [];
      let did = false;
      for (const a of cur) {
        let done = false;
        for (let idx = 0; idx < a.length; idx++) {
          const m = /^some\s+(\w+)\s+in\s+(.+)$/.exec(a[idx]);
          if (m) {
            const varName = m[1];
            const coll = m[2].trim();
            let elems: string[] | null = null;
            if (setConsts.has(coll)) {
              elems = setConsts.get(coll)!.map((v) => `"${String(v)}"`);
            } else if (coll.startsWith('[') && coll.endsWith(']')) {
              elems = splitTop(coll.slice(1, -1));
            }
            if (elems) {
              for (const e of elems) {
                nxt.push([
                  ...a.slice(0, idx),
                  ...a.slice(idx + 1).map((l) => substOutsideStrings(l, new Map([[varName, e]]))),
                ]);
              }
              done = true;
              did = true;
              break;
            }
          }
        }
        if (!done) nxt.push(a);
      }
      cur = nxt;
      if (!did) break;
    }
    out.push(...cur);
  }
  return out;
}

function presenceAtoms(body: string[]): [string, string][] | null {
  const atoms: [string, string][] = [];
  const re = new RegExp(`^object\\.get\\((.+),\\s*"([^"]+)",\\s*"${ABSENT}"\\)\\s*!=\\s*"${ABSENT}"$`);
  for (const line of body) {
    const m = re.exec(line);
    if (m) {
      atoms.push([m[1].trim(), m[2]]);
    } else if (/^some\s+\w+\s+in\s+/.test(line)) {
      continue;
    } else {
      return null;
    }
  }
  return atoms;
}

// ------------------------------------------------------- regex modelling ---
// regex.match（RE2）の部分集合を Z3 の正規表現に翻訳するための AST とパーサ。
// 対応する形: リテラル文字、文字クラス（範囲・否定・\d \w \s とその否定を含む）、
// `.`、量指定子 * + ? {n} {n,} {n,m}（lazy 形は言語が変わらないので同じ扱い）、
// グループ（(...) と (?:...)）、選択 |、先頭の ^ と末尾の $ のアンカー。
// それ以外（\b 等の表明、後方参照、POSIX クラス、非 BMP 文字、{1001} 超の繰り返し）は
// null を返して呼び出し側で従来通り無視させる（UNKNOWN 側に倒す）。
type ReAst =
  | { readonly k: 'char'; readonly c: string }
  | { readonly k: 'class'; readonly ranges: readonly (readonly [string, string])[]; readonly negated: boolean }
  | { readonly k: 'any' }
  | { readonly k: 'concat'; readonly parts: readonly ReAst[] }
  | { readonly k: 'alt'; readonly options: readonly ReAst[] }
  | { readonly k: 'star' | 'plus' | 'opt'; readonly inner: ReAst }
  | { readonly k: 'repeat'; readonly inner: ReAst; readonly lo: number; readonly hi: number | null };

interface ParsedRegex {
  readonly ast: ReAst;
  readonly anchoredStart: boolean;
  readonly anchoredEnd: boolean;
}

const MAX_REPEAT = 1000;

type EscapeResult =
  | { readonly kind: 'char'; readonly c: string }
  | { readonly kind: 'class'; readonly ranges: readonly (readonly [string, string])[]; readonly negated: boolean };

function escapeClassRanges(e: string): readonly (readonly [string, string])[] | null {
  if (e === 'd') return [['0', '9']];
  if (e === 'w') return [['0', '9'], ['A', 'Z'], ['_', '_'], ['a', 'z']];
  // RE2 の \s は [\t\n\f\r ]（\v を含まない）
  if (e === 's') return [['\t', '\t'], ['\n', '\n'], ['\f', '\f'], ['\r', '\r'], [' ', ' ']];
  return null;
}

function parseRegexEscape(e: string): EscapeResult | null {
  const ranges = escapeClassRanges(e.toLowerCase());
  if (ranges !== null && (e === 'd' || e === 'w' || e === 's' || e === 'D' || e === 'W' || e === 'S')) {
    return { kind: 'class', ranges, negated: e !== e.toLowerCase() };
  }
  const singles: Record<string, string> = {
    n: '\n', t: '\t', r: '\r', f: '\f', v: '\v', a: '\x07', '0': '\0',
  };
  if (Object.prototype.hasOwnProperty.call(singles, e)) return { kind: 'char', c: singles[e] };
  // escaped punctuation is the literal character itself; any other escaped
  // letter (RE2 would reject it as an invalid escape) is outside the subset
  if (e.length === 1 && !/[A-Za-z0-9]/.test(e) && e.toLowerCase() === e.toUpperCase()) {
    return { kind: 'char', c: e };
  }
  return null;
}

function parseRegexPattern(src: string): ParsedRegex | null {
  const chars = Array.from(src);
  let pos = 0;
  let anchoredStart = false;
  let anchoredEnd = false;
  if (chars[0] === '^') {
    anchoredStart = true;
    pos = 1;
  }
  const peek = (): string | null => (pos < chars.length ? chars[pos] : null);

  function parseClass(): ReAst | null {
    pos += 1; // consume '['
    let negated = false;
    if (peek() === '^') {
      negated = true;
      pos += 1;
    }
    const ranges: [string, string][] = [];
    let first = true;
    for (;;) {
      const c = peek();
      if (c === null) return null;
      if (c === ']' && !first) {
        pos += 1;
        break;
      }
      first = false;
      let lo: string;
      if (c === '\\') {
        pos += 1;
        const e = pos < chars.length ? parseRegexEscape(chars[pos]) : null;
        if (e === null) return null;
        pos += 1;
        if (e.kind === 'class') {
          // a negated class escape (\D 等) cannot be merged into a union
          if (e.negated) return null;
          for (const r of e.ranges) ranges.push([r[0], r[1]]);
          continue;
        }
        lo = e.c;
      } else if (c === '[' && chars[pos + 1] === ':') {
        return null; // POSIX class [:alpha:] is outside the subset
      } else {
        if (c.length !== 1) return null;
        lo = c;
        pos += 1;
      }
      // range: '-' followed by something other than the closing ']'
      if (peek() === '-' && pos + 1 < chars.length && chars[pos + 1] !== ']') {
        pos += 1;
        let hi: string;
        const hc = peek();
        if (hc === '\\') {
          pos += 1;
          const e = pos < chars.length ? parseRegexEscape(chars[pos]) : null;
          if (e === null || e.kind !== 'char') return null;
          pos += 1;
          hi = e.c;
        } else if (hc !== null && hc.length === 1) {
          hi = hc;
          pos += 1;
        } else {
          return null;
        }
        if (hi < lo) return null;
        ranges.push([lo, hi]);
      } else {
        ranges.push([lo, lo]);
      }
    }
    if (ranges.length === 0) return null;
    return { k: 'class', ranges, negated };
  }

  function parseAtom(): ReAst | null {
    const c = peek();
    if (c === null) return null;
    if (c === '(') {
      pos += 1;
      if (peek() === '?') {
        if (chars[pos + 1] !== ':') return null; // (?=...) (?!...) (?P...) etc.
        pos += 2;
      }
      const inner = parseAlt();
      if (inner === null || peek() !== ')') return null;
      pos += 1;
      return inner;
    }
    if (c === '[') return parseClass();
    if (c === '.') {
      pos += 1;
      return { k: 'any' };
    }
    if (c === '\\') {
      pos += 1;
      if (pos >= chars.length) return null;
      const e = parseRegexEscape(chars[pos]);
      if (e === null) return null;
      pos += 1;
      return e.kind === 'char' ? { k: 'char', c: e.c } : { k: 'class', ranges: e.ranges, negated: e.negated };
    }
    if (c === '^' || c === '$' || c === '*' || c === '+' || c === '?') return null;
    if (c.length !== 1) return null; // astral-plane char: outside the verified Z3 range
    pos += 1;
    return { k: 'char', c };
  }

  function parseRepeat(): ReAst | null {
    let atom = parseAtom();
    if (atom === null) return null;
    for (;;) {
      const c = peek();
      if (c === '*') {
        pos += 1;
        atom = { k: 'star', inner: atom };
      } else if (c === '+') {
        pos += 1;
        atom = { k: 'plus', inner: atom };
      } else if (c === '?') {
        pos += 1;
        atom = { k: 'opt', inner: atom };
      } else if (c === '{') {
        let j = pos + 1;
        let loStr = '';
        while (j < chars.length && /[0-9]/.test(chars[j])) {
          loStr += chars[j];
          j += 1;
        }
        if (loStr === '') return null;
        const lo = parseInt(loStr, 10);
        let hi: number | null = lo;
        if (chars[j] === ',') {
          j += 1;
          let hiStr = '';
          while (j < chars.length && /[0-9]/.test(chars[j])) {
            hiStr += chars[j];
            j += 1;
          }
          hi = hiStr === '' ? null : parseInt(hiStr, 10);
        }
        if (chars[j] !== '}') return null;
        if (lo > MAX_REPEAT || (hi !== null && (hi > MAX_REPEAT || hi < lo))) return null;
        pos = j + 1;
        atom = { k: 'repeat', inner: atom, lo, hi };
      } else {
        break;
      }
      // a '?' directly after a quantifier is the lazy marker; the language is the same
      if (peek() === '?') pos += 1;
    }
    return atom;
  }

  function parseConcat(): ReAst | null {
    const parts: ReAst[] = [];
    while (pos < chars.length && chars[pos] !== '|' && chars[pos] !== ')') {
      if (chars[pos] === '$' && pos === chars.length - 1) {
        anchoredEnd = true;
        pos += 1;
        break;
      }
      const atom = parseRepeat();
      if (atom === null) return null;
      parts.push(atom);
    }
    return { k: 'concat', parts };
  }

  function parseAlt(): ReAst | null {
    const options: ReAst[] = [];
    const first = parseConcat();
    if (first === null) return null;
    options.push(first);
    while (peek() === '|') {
      pos += 1;
      const nxt = parseConcat();
      if (nxt === null) return null;
      options.push(nxt);
    }
    return options.length === 1 ? options[0] : { k: 'alt', options };
  }

  const ast = parseAlt();
  if (ast === null || pos !== chars.length) return null;
  return { ast, anchoredStart, anchoredEnd };
}

// ---------------------------------------------------- constraint extraction --
const RESOLVE_RE = /^resolve\(\s*([\w.]+)\s*,\s*"([^"]+)"\s*\)$/;
const OVAL_RE = /^_pf_oval\(\s*(.+?)\s*,\s*"([^"]+)"\s*\)$/;
const GET_RE = /^object\.get\(\s*(.+?)\s*,\s*"([^"]+)"\s*(?:,\s*(.+?))?\s*\)$/;
const TONUM_RE = /^(?:_pf_tonum|to_number)\(\s*([\w.\[\]]+)\s*\)$/;

// _lib value-read helpers modelled by name. Every name below was verified
// against its definition in rules/_lib (2026-12-09) to have exactly the
// modelled shape; a helper whose definition changes shape must be dropped
// from these lists in the same change.
// Two-argument literal reads: resolve(V, "P") restricted to literal strings.
const LIT2_HELPERS = new Set([
  '_pf_lit', '_pf_s3xlib_lit', '_pf_docdb_lit', '_pf_iotlib_lit',
  '_pf_nfwlib_lit', '_pf_waflib_lit',
]);
// Object-form getters: object.get(o, "K", "__pf_absent") != "__pf_absent"
// (the _pf_cplib_get variant goes through its not-absent predicate and
// object.get(o, k, null); the returned value is the same).
const OGET_HELPERS = new Set([
  '_pf_batch_oget', '_pf_ecs_oget', '_pf_ekslib_oget', '_pf_elb_oget',
  '_pf_galib_oget', '_pf_bklib_get', '_pf_cplib_get', '_pf_ecrlib_get',
  '_pf_r53lib_get', '_pf_r53r_get', '_pf_r53z_get', '_pf_sd_get',
]);
// Resource-form getters: the same read through _pf_*_props(name), i.e. the
// value of Properties.K of the named resource.
const RGET_HELPERS = new Set([
  '_pf_batch_get', '_pf_docdb_get', '_pf_ecs_get', '_pf_ekslib_get',
  '_pf_elb_get', '_pf_galib_get', '_pf_gluelib_get', '_pf_lam_get',
  '_pf_neptunelib_get', '_pf_rds_get', '_pf_redshiftlib_get', '_pf_rsslib_get',
]);

// operand descriptor: ('value', objkey) | ('num', objkey) | ('free', name) | ('coll', name)
// plus two structured forms: 'split' (one element of a split() result, see
// SplitDef) and 'lower' (lower() applied to another string operand).
export type Operand =
  | { readonly kind: 'lit'; readonly lit: Literal }
  | { readonly kind: 'value' | 'num' | 'free' | 'coll'; readonly key: string }
  | { readonly kind: 'splitcoll'; readonly defId: string }
  | { readonly kind: 'split'; readonly defId: string; readonly index: number }
  | { readonly kind: 'lower'; readonly source: Operand };

/** A split(source, sep) decomposition, registered per alternative. */
interface SplitDef {
  readonly source: Operand;
  readonly sep: string;
}

export type Constraint =
  | { readonly type: 'present'; readonly key: string; readonly isPresent: boolean }
  | { readonly type: 'in'; readonly op: Operand; readonly vals: Literal[]; readonly line: string }
  | { readonly type: 'notin'; readonly op: Operand; readonly vals: Literal[]; readonly line: string }
  | { readonly type: 'cmp'; readonly lo: Operand; readonly op: string; readonly ro: Operand; readonly line: string }
  | { readonly type: 'strpred'; readonly op: Operand; readonly fn: 'contains' | 'startswith' | 'endswith'; readonly arg: string; readonly negated: boolean; readonly line: string }
  | { readonly type: 'regex'; readonly op: Operand; readonly parsed: ParsedRegex; readonly pattern: string; readonly negated: boolean; readonly line: string };

export class Alternative {
  readonly bindings = new Map<string, Operand>();
  readonly constraints: Constraint[] = [];
  readonly ignored: string[] = [];
  readonly notes: string[] = [];
  readonly splitDefs = new Map<string, SplitDef>();
  private litNoteRecorded = false;

  constructor(private readonly setConsts: Map<string, Literal['v'][]> = new Map()) {}

  /** _pf_*_lit をモデル化したことを 1 回だけ notes に残す。 */
  private noteLitModelled(): void {
    if (this.litNoteRecorded) return;
    this.litNoteRecorded = true;
    this.notes.push('_pf_*_lit modelled as the underlying value operand '
      + '(the not-a-resource-logical-id guard is subsumed by the resolve() abstraction)');
  }

  valueKey(obj: string, key: string): string {
    return `${obj.trim()}|${key}`;
  }

  /** Stable identity string for an operand (used to key split defs and guards). */
  operandId(op: Operand): string {
    switch (op.kind) {
      case 'lit': return `lit:${op.lit.t}:${JSON.stringify(op.lit.v)}`;
      case 'splitcoll': return `splitcoll:${op.defId}`;
      case 'split': return `${op.defId}[${op.index}]`;
      case 'lower': return `lower(${this.operandId(op.source)})`;
      default: return `${op.kind}:${op.key}`;
    }
  }

  private registerSplit(source: Operand, sep: string): string {
    const defId = `split(${this.operandId(source)}, ${JSON.stringify(sep)})`;
    if (!this.splitDefs.has(defId)) this.splitDefs.set(defId, { source, sep });
    return defId;
  }

  private static isStringSource(op: Operand): boolean {
    return op.kind === 'value' || op.kind === 'free' || op.kind === 'split' || op.kind === 'lower'
      || (op.kind === 'lit' && op.lit.t === 'str');
  }

  /** split(SRC, "sep") as a whole array: a 'splitcoll' operand, or null if unmodelled. */
  splitArrayOperand(expr: string): Operand | null {
    const args = parseCallArgs(expr, 'split');
    if (!args || args.length !== 2) return null;
    const src = this.resolveOperand(args[0]);
    if (!src || !Alternative.isStringSource(src)) return null;
    let sep: string | null = null;
    const sepLit = parseLiteral(args[1]);
    if (sepLit && sepLit.t === 'str') sep = sepLit.v;
    else {
      const so = this.resolveOperand(args[1]);
      if (so && so.kind === 'lit' && so.lit.t === 'str') sep = so.lit.v;
    }
    // An empty separator splits into characters (OPA/Go semantics for
    // split(s, "")); that form is deliberately not modelled.
    if (sep === null || sep === '') return null;
    return { kind: 'splitcoll', defId: this.registerSplit(src, sep) };
  }

  /** split(...)[N] or parts[N] where parts is bound to a split() result. */
  splitElementOperand(expr: string): Operand | null {
    const ti = parseTrailingIndex(expr);
    if (!ti) return null;
    const arr = this.splitArrayOperand(ti.arr);
    if (arr && arr.kind === 'splitcoll') return { kind: 'split', defId: arr.defId, index: ti.index };
    if (/^\w+$/.test(ti.arr)) {
      const b = this.bindings.get(ti.arr);
      if (b && b.kind === 'splitcoll') return { kind: 'split', defId: b.defId, index: ti.index };
    }
    return null;
  }

  /** lower(EXPR): ASCII case folding of the source operand (see header note). */
  lowerOperand(expr: string): Operand | null {
    const args = parseCallArgs(expr, 'lower');
    if (!args || args.length !== 1) return null;
    const src = this.resolveOperand(args[0]);
    if (!src) return null;
    if (src.kind === 'lit') {
      // A literal source folds exactly iff it is ASCII; a non-ASCII literal
      // may fold differently under Unicode rules, so it stays unmodelled.
      if (src.lit.t === 'str' && isAscii(src.lit.v)) {
        return { kind: 'lit', lit: { t: 'str', v: src.lit.v.toLowerCase() } };
      }
      return null;
    }
    if (src.kind === 'value' || src.kind === 'free' || src.kind === 'split' || src.kind === 'lower') {
      return { kind: 'lower', source: src };
    }
    return null;
  }

  /** resolve(V, "path") and resolve(V, sprintf("fmt", [literals])) as a value operand. */
  resolveCallOperand(expr: string): Operand | null {
    const args = parseCallArgs(expr, 'resolve');
    if (!args || args.length !== 2) return null;
    if (!/^[\w.]+$/.test(args[0])) return null;
    const p = parseLiteral(args[1]);
    if (p && p.t === 'str') return { kind: 'value', key: this.valueKey(args[0], p.v) };
    const path = evalSprintfText(args[1]);
    if (path !== null) return { kind: 'value', key: this.valueKey(args[0], path) };
    return null;
  }

  /** Return an operand descriptor for an operand expr. */
  resolveOperand(exprRaw: string): Operand | null {
    const expr = exprRaw.trim();
    const lit = parseLiteral(expr);
    if (lit) return { kind: 'lit', lit };
    // literal extraction helpers: _pf_lit(V, "P") and the per-service
    // two-argument _pf_*_lit(V, "P") helpers are resolve(V, "P") restricted
    // to literal values; _pf_s3lib_lit(EXPR) is the identity on EXPR's
    // literal value. All are modelled as the underlying value operand (see
    // the header note on the logical-id guard). The two-argument names are
    // an allowlist: every listed helper was verified to have the identical
    // definition shape (resolve + is_string + not-a-logical-id) in
    // rules/_lib (value / s3express / docdb / iot / networkfirewall / wafv2).
    // _pf_has_lit / _pf_is_lit are predicates, not value functions, and are
    // deliberately NOT in the list. Forms whose inner expression does not
    // resolve to a value operand (sprintf-built paths, collections, ...)
    // stay unmodelled.
    let m = /^(_pf_\w*lit)\(\s*([\w.]+)\s*,\s*"([^"]+)"\s*\)$/.exec(expr);
    if (m && LIT2_HELPERS.has(m[1])) {
      this.noteLitModelled();
      return { kind: 'value', key: this.valueKey(m[2], m[3]) };
    }
    m = /^_pf_s3lib_lit\((.*)\)$/.exec(expr);
    if (m) {
      const inner = this.resolveOperand(m[1]);
      if (inner && (inner.kind === 'value' || (inner.kind === 'lit' && inner.lit.t === 'str'))) {
        this.noteLitModelled();
        return inner;
      }
      return null;
    }
    // _pf_num(V, "P") (rules/_lib/lists.rego): the numeric read of
    // resolve(V, "P") through _pf_tonum. Same key as _pf_tonum(resolve(...)).
    m = /^_pf_num\(\s*([\w.]+)\s*,\s*"([^"]+)"\s*\)$/.exec(expr);
    if (m) return { kind: 'num', key: this.valueKey(m[1], m[2]) };
    // _pf_onum(o, "K") (rules/_lib/value.rego): _pf_tonum(o[K]). Same key
    // as _pf_tonum(object.get(o, "K")).
    m = /^_pf_onum\(\s*(.+?)\s*,\s*"([^"]+)"\s*\)$/.exec(expr);
    if (m) return { kind: 'num', key: this.valueKey(m[1], m[2]) };
    // object-form getters: _pf_*_oget(o, "K") and the (o, k) *_get helpers
    // are _pf_oval under a per-service name: object.get(o, "K",
    // "__pf_absent") required to differ from the sentinel. Allowlist of
    // names verified to have exactly that definition in rules/_lib.
    m = /^(_pf_\w+)\(\s*(.+?)\s*,\s*"([^"]+)"\s*\)$/.exec(expr);
    if (m && OGET_HELPERS.has(m[1])) {
      return { kind: 'value', key: this.valueKey(m[2], m[3]) };
    }
    // resource-form getters: _pf_*_get(name, "K") defined via
    // _pf_*_props(name) = input.resources[name].properties, i.e. the value
    // of Properties.K of the named resource. Keyed like
    // resolve(name, "Properties.K") so constraints on the same property
    // through different read paths share one Z3 variable.
    if (m && RGET_HELPERS.has(m[1])) {
      return { kind: 'value', key: this.valueKey(m[2], `Properties.${m[3]}`) };
    }
    // _pf_ecs_cget(c, "K") is _pf_ecs_oget(c.value, "K").
    m = /^_pf_ecs_cget\(\s*([\w.]+)\s*,\s*"([^"]+)"\s*\)$/.exec(expr);
    if (m) return { kind: 'value', key: this.valueKey(`${m[1]}.value`, m[2]) };
    // resolve() with a literal or constant-sprintf path, split() results
    // (whole array and constant-index elements), and lower().
    const rc = this.resolveCallOperand(expr);
    if (rc) return rc;
    const se = this.splitElementOperand(expr);
    if (se) return se;
    const sa = this.splitArrayOperand(expr);
    if (sa) return sa;
    const lw = this.lowerOperand(expr);
    if (lw) return lw;
    m = RESOLVE_RE.exec(expr);
    if (m) return { kind: 'value', key: this.valueKey(m[1], m[2]) };
    m = OVAL_RE.exec(expr);
    if (m) return { kind: 'value', key: this.valueKey(m[1], m[2]) };
    m = GET_RE.exec(expr);
    if (m) return { kind: 'value', key: this.valueKey(m[1], m[2]) };
    // _pf_tonum(EXPR) / to_number(EXPR) with a non-atomic inner expression
    // (e.g. _pf_tonum(split(c, "/")[1])): the numeric read of a value operand
    // keys like the value; anything else keeps the existing free-number
    // treatment keyed by the inner expression text.
    const tn = parseCallArgs(expr, '_pf_tonum') ?? parseCallArgs(expr, 'to_number');
    if (tn && tn.length === 1) {
      const inner = this.resolveOperand(tn[0]);
      if (inner && inner.kind === 'value') return { kind: 'num', key: inner.key };
      return { kind: 'free', key: `num:${tn[0]}` };
    }
    m = TONUM_RE.exec(expr);
    if (m) {
      const inner = this.resolveOperand(m[1]);
      if (inner && inner.kind === 'value') return { kind: 'num', key: inner.key };
      return { kind: 'free', key: `num:${m[1]}` };
    }
    // count(EXPR): a split() result gets a dedicated numeric operand linked
    // to the decomposition in Z3 (splitcount:); any other expression keeps
    // the free-number treatment, now keyed by the full argument text so the
    // same count() expression in several lines shares one variable
    // (previously only count(ident) was recognised at all).
    const cnt = parseCallArgs(expr, 'count');
    if (cnt && cnt.length === 1) {
      const arg = cnt[0];
      const arr = this.splitArrayOperand(arg);
      if (arr && arr.kind === 'splitcoll') return { kind: 'num', key: `splitcount:${arr.defId}` };
      if (/^\w+$/.test(arg)) {
        const b = this.bindings.get(arg);
        if (b && b.kind === 'splitcoll') return { kind: 'num', key: `splitcount:${b.defId}` };
      }
      return { kind: 'num', key: `count:${arg}` };
    }
    m = /^([\w]+)\[([\w.\[\]]+)\]$/.exec(expr); // table lookup
    if (m) return { kind: 'free', key: `table:${expr}` };
    if (/^[\w.\[\]]+$/.test(expr)) {
      if (this.bindings.has(expr)) return this.bindings.get(expr)!;
      // The value of a flatten_list element itself (`c.value` for
      // `some c in flatten_list(...)`) is the template value written at that
      // path: the same abstraction already used when it appears as the
      // object of an object.get, so treat it as a value operand keyed by the
      // element expression.
      if (/\.value$/.test(expr)) return { kind: 'value', key: expr };
      return { kind: 'free', key: expr };
    }
    return null;
  }

  addBinding(ident: string, rhsRaw: string): boolean {
    const rhs = rhsRaw.trim();
    const m = GET_RE.exec(rhs);
    if (m) {
      this.bindings.set(ident, { kind: 'value', key: this.valueKey(m[1], m[2]) });
      const dflt = (m[3] ?? '').trim();
      if (![`"${ABSENT}"`, 'null', '[]', '{}'].includes(dflt)) {
        this.notes.push(`object.get default ${dflt} for ${ident}: default value not modelled`);
      }
      return true;
    }
    const r = this.resolveOperand(rhs);
    if (r && (r.kind === 'value' || r.kind === 'num' || r.kind === 'splitcoll'
      || r.kind === 'split' || r.kind === 'lower')) {
      this.bindings.set(ident, r);
      return true;
    }
    if (/^[\w.\[\]]+$/.test(rhs)) {
      if (this.bindings.has(rhs)) {
        this.bindings.set(ident, this.bindings.get(rhs)!);
      } else {
        this.bindings.set(ident, { kind: 'free', key: rhs });
      }
      return true;
    }
    if (/flatten_list\(/.test(rhs)) {
      this.bindings.set(ident, { kind: 'coll', key: ident });
      return true;
    }
    return false;
  }

  parseLine(line: string): void {
    // binding:  ident := rhs
    let m = /^([\w]+)\s*:=\s*(.+)$/.exec(line);
    if (m) {
      if (!this.addBinding(m[1], m[2])) this.ignored.push(line);
      return;
    }
    // string predicates:  [not] contains|startswith|endswith(operand, "lit")
    // (checked before the comparison branch: a literal containing an operator
    // character would otherwise be misparsed as a comparison)
    m = /^(not\s+)?(contains|startswith|endswith)\(\s*(.+?)\s*,\s*("(?:[^"\\]|\\.)*")\s*\)$/.exec(line);
    if (m) {
      const op = this.resolveOperand(m[3]);
      const arg = parseLiteral(m[4]);
      if (op && arg && arg.t === 'str'
        && (op.kind === 'value' || op.kind === 'free' || op.kind === 'split' || op.kind === 'lower'
          || (op.kind === 'lit' && op.lit.t === 'str'))) {
        this.constraints.push({
          type: 'strpred',
          op,
          fn: m[2] as 'contains' | 'startswith' | 'endswith',
          arg: arg.v,
          negated: m[1] !== undefined,
          line,
        });
      } else {
        this.ignored.push(line);
      }
      return;
    }
    // regex match:  [not] regex.match("pattern", operand) — the pattern may
    // also be a rego raw string (backticks). Patterns outside the supported
    // RE2 subset parse to null and the line stays unmodelled.
    m = /^(not\s+)?regex\.match\(\s*("(?:[^"\\]|\\.)*"|`[^`]*`)\s*,\s*(.+?)\s*\)$/.exec(line);
    if (m) {
      const pat = parseLiteral(m[2]);
      const op = this.resolveOperand(m[3]);
      const parsed = pat && pat.t === 'str' ? parseRegexPattern(pat.v) : null;
      if (op && parsed
        && (op.kind === 'value' || op.kind === 'free' || op.kind === 'split' || op.kind === 'lower'
          || (op.kind === 'lit' && op.lit.t === 'str'))) {
        this.constraints.push({ type: 'regex', op, parsed, pattern: pat && pat.t === 'str' ? pat.v : '', negated: m[1] !== undefined, line });
      } else {
        this.ignored.push(line);
      }
      return;
    }
    // negated membership:  not operand in { ... } / [ ... ]
    // (an exact encoding for a finite literal set: a conjunction of !=)
    m = /^not\s+(.+?)\s+in\s+(\{.*\}|\[.*\])$/.exec(line);
    if (m) {
      const op = this.resolveOperand(m[1]);
      const vals = splitTop(m[2].slice(1, -1)).map((t) => parseLiteral(t)).filter((v): v is Literal => v !== null);
      if (op && op.kind !== 'coll' && op.kind !== 'splitcoll' && vals.some((v) => v.t === 'str')) {
        this.constraints.push({ type: 'notin', op, vals, line });
      } else {
        this.ignored.push(line);
      }
      return;
    }
    // negated set-constant membership:  not _pf_set[operand]
    m = /^not\s+(_pf_\w+)\[\s*(.+?)\s*\]$/.exec(line);
    if (m && this.setConsts.has(m[1])) {
      const op = this.resolveOperand(m[2]);
      const vals = (this.setConsts.get(m[1]) ?? [])
        .map((v) => valueToLiteral(v))
        .filter((v): v is Literal => v !== null);
      if (op && op.kind !== 'coll' && op.kind !== 'splitcoll' && vals.some((v) => v.t === 'str')) {
        this.constraints.push({ type: 'notin', op, vals, line });
      } else {
        this.ignored.push(line);
      }
      return;
    }
    // set-constant membership:  [not] operand in _pf_set
    // (the same finite-set encoding as the literal-set forms above)
    m = /^(not\s+)?(.+?)\s+in\s+(_pf_\w+)$/.exec(line);
    if (m && this.setConsts.has(m[3])) {
      const op = this.resolveOperand(m[2]);
      const vals = (this.setConsts.get(m[3]) ?? [])
        .map((v) => valueToLiteral(v))
        .filter((v): v is Literal => v !== null);
      if (op && op.kind !== 'coll' && op.kind !== 'splitcoll' && vals.some((v) => v.t === 'str')) {
        this.constraints.push({ type: m[1] ? 'notin' : 'in', op, vals, line });
      } else {
        this.ignored.push(line);
      }
      return;
    }
    // membership:  operand in { ... } / [ ... ]
    m = /^(.+?)\s+in\s+(\{.*\}|\[.*\])$/.exec(line);
    if (m) {
      const op = this.resolveOperand(m[1]);
      const vals = splitTop(m[2].slice(1, -1)).map((t) => parseLiteral(t)).filter((v): v is Literal => v !== null);
      if (op && op.kind !== 'coll' && op.kind !== 'splitcoll' && vals.length) {
        this.constraints.push({ type: 'in', op, vals, line });
      } else {
        this.ignored.push(line);
      }
      return;
    }
    // comparison:  A op B   (op at top level)
    m = /^(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$/.exec(line);
    if (m) {
      const lhs = m[1];
      const op = m[2];
      const rhs = m[3];
      // presence idioms first
      const gm = GET_RE.exec(lhs.trim());
      if (gm && eqLiteral(parseLiteral(rhs), { t: 'str', v: ABSENT })) {
        const key = this.valueKey(gm[1], gm[2]);
        this.constraints.push({ type: 'present', key, isPresent: op === '!=' });
        return;
      }
      const lo = this.resolveOperand(lhs);
      const ro = this.resolveOperand(rhs);
      if (lo && ro && lo.kind !== 'coll' && lo.kind !== 'splitcoll'
        && ro.kind !== 'coll' && ro.kind !== 'splitcoll') {
        this.constraints.push({ type: 'cmp', lo, op, ro, line });
      } else {
        this.ignored.push(line);
      }
      return;
    }
    // anything else: type guards, calls, etc.
    this.ignored.push(line);
  }
}

// ------------------------------------------------------------ z3 encoding ----
type OperandExpr =
  | { readonly kind: 'str'; readonly expr: StrExpr }
  | { readonly kind: 'bool'; readonly expr: BoolExpr }
  | { readonly kind: 'int'; readonly expr: ArithExpr }
  | { readonly kind: 'null'; readonly expr: null }
  | { readonly kind: 'free'; readonly key: string };

interface SplitNeed {
  maxIndex: number;
  count: boolean;
}

export class Z3Model {
  readonly solver: InstanceType<Z3Ctx['Solver']>;
  private readonly strVars = new Map<string, StrExpr>();
  private readonly boolVars = new Map<string, BoolExpr>();
  private readonly intVars = new Map<string, ArithExpr>();
  private readonly presentVars = new Map<string, BoolExpr>();
  private readonly skippedChecks = new Set<string>();
  private readonly defState = new Map<string, { upto: number; segments: SeqExpr[] }>();
  private readonly defNeeded = new Map<string, SplitNeed>();
  readonly reasons: string[] = [];
  /**
   * solver.add に渡した式の全記録。「モデル化できた」の基準は制約数では
   * なく式数: 符号化に失敗した制約（文字列 vs 数値の比較など）は制約と
   * して数えられても式を 1 つも生まず、その選択肢は空のソルバで SAT に
   * なってしまう（pf-s3express-bucket-zone-mismatch が実例）。
   */
  readonly formulas: BoolExpr[] = [];
  /**
   * 式を 1 つも生まないが「構成により充足可能」と証明済みの制約の数
   * （有限集合の補集合に対する否定所属など）。符号化できなかった制約
   * （文字列 vs 数値の比較など）はここには数えない。モデル化の基準は
   * formulas.length + byConstruction > 0。
   */
  byConstruction = 0;

  constructor(
    private readonly schemas: Map<string, TypeSchema>,
    private readonly varTypes: Map<string, string>,
    /**
     * オペランドキーの写像（crossrule-scan が 2 ルールで変数を共有させる
     * ために正規化キーを差し込む）。既定は恒等で、単一ルールの判定は不変。
     */
    private readonly keyFn: (key: string) => string = (k) => k,
    private readonly splitDefs: ReadonlyMap<string, SplitDef> = new Map(),
  ) {
    this.solver = new Z3!.Solver();
    this.solver.set('timeout', SOLVER_TIMEOUT_MS);
    // add を記録する（crossrule-scan が選択肢の式を再結合するためにも使う）。
    const origAdd = this.solver.add.bind(this.solver);
    (this.solver as unknown as { add: (...args: unknown[]) => void }).add = (...args: unknown[]) => {
      for (const a of args) {
        if (Array.isArray(a)) this.formulas.push(...(a as BoolExpr[]));
        else this.formulas.push(a as BoolExpr);
      }
      return (origAdd as (...a: unknown[]) => void)(...args);
    };
  }

  private svar(key: string): StrExpr {
    const k = this.keyFn(key);
    if (!this.strVars.has(k)) this.strVars.set(k, Z3!.String.const(`s:${k}`));
    return this.strVars.get(k)!;
  }

  private bvar(key: string): BoolExpr {
    const k = this.keyFn(key);
    if (!this.boolVars.has(k)) this.boolVars.set(k, Z3!.Bool.const(`b:${k}`));
    return this.boolVars.get(k)!;
  }

  ivar(key: string): ArithExpr {
    const k = this.keyFn(key);
    if (!this.intVars.has(k)) this.intVars.set(k, Z3!.Int.const(`n:${k}`));
    return this.intVars.get(k)!;
  }

  private pvar(key: string): BoolExpr {
    const k = this.keyFn(key);
    if (!this.presentVars.has(k)) this.presentVars.set(k, Z3!.Bool.const(`p:${k}`));
    return this.presentVars.get(k)!;
  }

  private need(defId: string): SplitNeed {
    if (!this.defNeeded.has(defId)) this.defNeeded.set(defId, { maxIndex: 0, count: false });
    return this.defNeeded.get(defId)!;
  }

  /** Record which split decompositions the constraints actually need. */
  private collectOperand(op: Operand): void {
    if (op.kind === 'split') {
      const n = this.need(op.defId);
      n.maxIndex = Math.max(n.maxIndex, op.index);
      const def = this.splitDefs.get(op.defId);
      if (def) this.collectOperand(def.source);
    } else if (op.kind === 'lower') {
      this.collectOperand(op.source);
    } else if (op.kind === 'num' && op.key.startsWith('splitcount:')) {
      const defId = op.key.slice('splitcount:'.length);
      this.need(defId).count = true;
      const def = this.splitDefs.get(defId);
      if (def) this.collectOperand(def.source);
    }
  }

  /**
   * The value-operand key at the bottom of a lower()/split() chain, or null.
   * Presence and property-existence for a transformed operand are the
   * underlying value's: lower(split(...)) is undefined exactly when the
   * innermost resolve()/object.get is.
   */
  private valueKeyOf(op: Operand): string | null {
    if (op.kind === 'value') return op.key;
    if (op.kind === 'lower') return this.valueKeyOf(op.source);
    if (op.kind === 'split') {
      const def = this.splitDefs.get(op.defId);
      return def ? this.valueKeyOf(def.source) : null;
    }
    return null;
  }

  /** Z3 string expression for a string-valued operand, or null if not expressible. */
  private strExprOf(op: Operand): SeqExpr | null {
    if (op.kind === 'lit') {
      return op.lit.t === 'str' ? Z3!.String.val(op.lit.v) as unknown as SeqExpr : null;
    }
    if (op.kind === 'value') return this.svar(op.key) as unknown as SeqExpr;
    if (op.kind === 'free') return this.svar(`free:${op.key}`) as unknown as SeqExpr;
    if (op.kind === 'split') {
      this.ensureDef(op.defId);
      const st = this.defState.get(op.defId);
      return st ? st.segments[op.index] ?? null : null;
    }
    if (op.kind === 'lower') {
      const s = this.strExprOf(op.source);
      return s === null ? null : this.lowerExpr(s);
    }
    return null;
  }

  /**
   * ASCII case folding as a chain of single-character replaceAll calls.
   * This is exactly Go's strings.ToLower for ASCII input. For non-ASCII
   * input it is the identity on characters Unicode would fold, so the
   * modelled lower() has a LARGER image than the real one: a SAT verdict
   * may rest on a non-ASCII uppercase value the real lower() would fold
   * (an over-approximation, the safe direction for this scanner), and an
   * UNSAT verdict is exact whenever the source is not also pinned by a
   * non-ASCII literal — extractAlternative drops lower-derived constraints
   * in that one case, where the two could interact unsoundly.
   */
  private lowerExpr(s: SeqExpr): SeqExpr {
    let e = s;
    for (let c = 65; c <= 90; c++) {
      e = e.replaceAll(String.fromCharCode(c), String.fromCharCode(c + 32)) as SeqExpr;
    }
    const note = 'lower() modelled as ASCII case folding (non-ASCII case mappings treated as identity: over-approximation)';
    if (!this.skippedChecks.has(note)) {
      this.skippedChecks.add(note);
      this.reasons.push(note);
    }
    return e;
  }

  /**
   * Assert the decomposition of one split() definition up to the largest
   * index any constraint uses (K): source == e0 sep e1 ... sep eK, or
   * source == e0 sep ... sep eK sep tail, with every ei separator-free.
   * That is the exact projection of split() onto its first K+1 elements:
   * an element access in Rego is undefined unless the element exists, so
   * using index K is precisely "at least K+1 elements, the first K+1 being
   * e0..eK". When count() of the same split is also used, the hasTail
   * branch is linked to the count variable (no tail: count == K+1;
   * tail: count >= K+2, and every such count is achievable).
   */
  private ensureDef(defId: string): void {
    if (this.defState.has(defId)) return;
    const def = this.splitDefs.get(defId);
    const need = this.defNeeded.get(defId) ?? { maxIndex: 0, count: false };
    const K = Math.max(0, need.maxIndex);
    const segments: SeqExpr[] = [];
    for (let i = 0; i <= K; i++) {
      segments.push(this.svar(`split:${defId}[${i}]`) as unknown as SeqExpr);
    }
    this.defState.set(defId, { upto: K, segments });
    if (!def) return;
    const src = this.strExprOf(def.source);
    if (src === null) return;
    const sepE = Z3!.String.val(def.sep) as unknown as SeqExpr;
    for (const seg of segments) this.solver.add(Z3!.Not(seg.contains(def.sep)));
    let prefix = segments[0];
    for (let i = 1; i <= K; i++) prefix = prefix.concat(sepE).concat(segments[i]) as SeqExpr;
    const tail = this.svar(`split-tail:${defId}`) as unknown as SeqExpr;
    const hasTail = this.bvar(`split-hastail:${defId}`);
    this.solver.add(Z3!.Or(
      Z3!.And(Z3!.Not(hasTail), src.eq(prefix)),
      Z3!.And(hasTail, src.eq(prefix.concat(sepE).concat(tail))),
    ));
    if (need.count) {
      const cnt = this.ivar(`splitcount:${defId}`);
      this.solver.add(Z3!.Or(hasTail, cnt.eq(Z3!.Int.val(K + 1))));
      this.solver.add(Z3!.Or(Z3!.Not(hasTail), cnt.ge(Z3!.Int.val(K + 2))));
    }
    const vk = this.valueKeyOf(def.source);
    if (vk !== null) {
      this.checkPropertyExists(vk);
      this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
    }
  }

  private static propName(key: string): string {
    const raw = key.includes('|') ? key.split('|')[1] : key;
    const parts = raw.split('.');
    return parts[parts.length - 1];
  }

  /**
   * オペランドキー（`対象変数|パス`）から、その変数が指すリソースタイプの
   * スキーマを引く。タイプが決められない／スナップショットに無い場合は
   * チェックを付けず、理由を 1 回だけ notes に残して null を返す。
   */
  private schemaFor(key: string): { type: string; schema: TypeSchema } | null {
    if (!key.includes('|')) return null;
    const obj = key.split('|')[0];
    const type = this.varTypes.get(obj) ?? null;
    if (type === null) {
      const note = `existence check skipped for ${key}: resource type of '${obj}' could not be determined`;
      if (!this.skippedChecks.has(note)) {
        this.skippedChecks.add(note);
        this.reasons.push(note);
      }
      return null;
    }
    const schema = this.schemas.get(type);
    if (!schema) {
      const note = `existence check skipped for ${key}: no provider schema snapshot for ${type}`;
      if (!this.skippedChecks.has(note)) {
        this.skippedChecks.add(note);
        this.reasons.push(note);
      }
      return null;
    }
    return { type, schema };
  }

  private checkPropertyExists(key: string): void {
    if (!key.includes('|')) return;
    const raw = key.split('|')[1];
    if (raw.startsWith('Properties.')) {
      const found = this.schemaFor(key);
      if (found === null) return;
      const first = raw.slice('Properties.'.length).split('.')[0];
      if (!found.schema.topProps.has(first)) {
        this.solver.add(Z3!.Bool.val(false));
        this.reasons.push(`property path Properties.${first}... does not exist in ${found.type} schema`);
      }
    }
  }

  /**
   * enum の値集合は制約として課さない（ヘッダー参照: テンプレートには
   * enum 外のリテラルを書け、ルールはその値で発火するので、課すと
   * pf-s3-website-protocol-enum のような正当なルールを誤って DEAD に
   * する）。ここでは、比較相手のリテラルのうち enum の外にあるものを
   * notes に残すだけにする。その場合ルールはスキーマ不正な値でのみ
   * 発火するが、それは矛盾ではない。
   */
  private noteEnumOutside(key: string, lits: string[]): void {
    if (!key.includes('|') || lits.length === 0) return;
    const found = this.schemaFor(key);
    if (found === null) return;
    const raw = key.split('|')[1];
    // resolve() のフルパスが分かる場合はパス単位で引く。それ以外（部分
    // オブジェクト経由でパスが失われている場合）はリーフ名の和集合で引く。
    let vals: string[] | undefined;
    if (raw.startsWith('Properties.')) {
      vals = found.schema.enumsByPath.get(raw.slice('Properties.'.length));
    }
    if (vals === undefined) vals = found.schema.enumsByLeaf.get(Z3Model.propName(key));
    if (vals === undefined) return;
    const set = new Set(vals);
    const outside = lits.filter((v) => !set.has(v));
    if (outside.length === 0) return;
    const note = `literal(s) ${JSON.stringify(outside)} are outside the ${found.type} schema enum `
      + `for ${Z3Model.propName(key)} ${JSON.stringify(vals)}: the rule can still fire on such `
      + 'template values (a schema enum constrains deploys, not template contents), so this is not a contradiction';
    if (!this.skippedChecks.has(note)) {
      this.skippedChecks.add(note);
      this.reasons.push(note);
    }
  }

  private allCharRe(): ReExpr {
    return Z3!.AllChar(Z3!.Re.sort(Z3!.String.sort()));
  }

  /** Build the Z3 regex for a parsed RE2-subset pattern (see parseRegexPattern). */
  private buildRe(ast: ReAst): ReExpr {
    switch (ast.k) {
      case 'char':
        return Z3!.Re.toRe(ast.c);
      case 'any':
        // RE2 `.` is any single character except '\n'
        return this.allCharRe().intersect(Z3!.Re.toRe('\n').complement());
      case 'class': {
        let u: ReExpr | null = null;
        for (const [lo, hi] of ast.ranges) {
          const r = lo === hi ? Z3!.Re.toRe(lo) : Z3!.Range(lo, hi);
          u = u === null ? r : u.union(r);
        }
        const base = u!;
        // A negated class is a single character outside the set (RE2 negated
        // classes do match '\n', unlike `.`): AllChar fixes the length to 1.
        return ast.negated ? this.allCharRe().intersect(base.complement()) : base;
      }
      case 'concat': {
        if (ast.parts.length === 0) return Z3!.Re.toRe('');
        return ast.parts.map((p) => this.buildRe(p)).reduce((a, b) => a.concat(b));
      }
      case 'alt':
        return ast.options.map((o) => this.buildRe(o)).reduce((a, b) => a.union(b));
      case 'star':
        return this.buildRe(ast.inner).star();
      case 'plus':
        return this.buildRe(ast.inner).plus();
      case 'opt':
        return this.buildRe(ast.inner).option();
      case 'repeat': {
        if (ast.lo === 0 && ast.hi === 0) return Z3!.Re.toRe('');
        const inner = this.buildRe(ast.inner);
        if (ast.hi === null) return ast.lo === 0 ? inner.star() : inner.loop(ast.lo, 0);
        return inner.loop(ast.lo, ast.hi);
      }
      default:
        throw new Error('unreachable ReAst');
    }
  }

  private addStrPred(c: Extract<Constraint, { type: 'strpred' } | { type: 'regex' }>): void {
    const oe = this.operandExpr(c.op);
    let s: SeqExpr | null = null;
    if (oe.kind === 'str') s = oe.expr as SeqExpr;
    else if (oe.kind === 'free') s = this.svar(`free:${oe.key}`) as SeqExpr;
    if (s === null) {
      this.reasons.push(`string predicate on non-string operand not modelled: ${c.line}`);
      return;
    }
    const vk = this.valueKeyOf(c.op);
    if (vk !== null) {
      this.checkPropertyExists(vk);
      // The predicate line can only succeed when the value is present (an
      // absent resolve() is undefined; a non-string default fails the
      // builtin), so presence is asserted exactly as for string comparisons.
      // No applyEnum here, by design (see the header note): string-shape
      // conditions judge values outside the schema enum.
      this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
    }
    let pred: BoolExpr;
    if (c.type === 'strpred') {
      const arg = Z3!.String.val(c.arg);
      pred = c.fn === 'contains' ? s.contains(c.arg)
        : c.fn === 'startswith' ? arg.prefixOf(s)
          : arg.suffixOf(s);
    } else {
      // regex.match is an unanchored search: pad the side(s) without an
      // anchor with (any char)* to reproduce the search semantics.
      let re = this.buildRe(c.parsed.ast);
      const anyStar = this.allCharRe().star();
      if (!c.parsed.anchoredStart) re = anyStar.concat(re);
      if (!c.parsed.anchoredEnd) re = re.concat(anyStar);
      pred = Z3!.InRe(s, re);
    }
    this.solver.add(c.negated ? Z3!.Not(pred) : pred);
  }

  private operandExpr(operand: Operand): OperandExpr {
    if (operand.kind === 'lit') {
      const lit = operand.lit;
      if (lit.t === 'str') return { kind: 'str', expr: Z3!.String.val(lit.v) };
      if (lit.t === 'bool') return { kind: 'bool', expr: Z3!.Bool.val(lit.v) };
      if (lit.t === 'int') return { kind: 'int', expr: Z3!.Int.val(lit.v) };
      return { kind: 'null', expr: null };
    }
    if (operand.kind === 'value') return { kind: 'str', expr: this.svar(operand.key) };
    if (operand.kind === 'split' || operand.kind === 'lower') {
      const e = this.strExprOf(operand);
      return e !== null
        ? { kind: 'str', expr: e as unknown as StrExpr }
        : { kind: 'null', expr: null };
    }
    if (operand.kind === 'num') {
      if (operand.key.startsWith('splitcount:')) {
        this.ensureDef(operand.key.slice('splitcount:'.length));
      }
      return { kind: 'int', expr: this.ivar(operand.key) };
    }
    if (operand.kind === 'free') return { kind: 'free', key: operand.key };
    return { kind: 'null', expr: null };
  }

  add(alt: Alternative, include: (c: Constraint) => boolean = () => true): void {
    // Pre-pass: work out how much of each split() decomposition the
    // constraints need before any of it is asserted.
    for (const c of alt.constraints) {
      if (!include(c)) continue;
      if (c.type === 'in' || c.type === 'notin' || c.type === 'strpred' || c.type === 'regex') {
        this.collectOperand(c.op);
      } else if (c.type === 'cmp') {
        this.collectOperand(c.lo);
        this.collectOperand(c.ro);
      }
    }
    for (const c of alt.constraints) {
      if (!include(c)) continue;
      if (c.type === 'present') {
        this.solver.add(this.pvar(c.key).eq(Z3!.Bool.val(c.isPresent)));
        continue;
      }
      if (c.type === 'in' || c.type === 'notin') {
        const oe = this.operandExpr(c.op);
        if (oe.kind === 'str') {
          const vk = this.valueKeyOf(c.op);
          if (vk !== null) {
            this.checkPropertyExists(vk);
            this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
          }
          const strs = c.vals
            .filter((v) => v.t === 'str')
            .map((v) => (v as { v: string }).v);
          if (c.op.kind === 'value') this.noteEnumOutside(c.op.key, strs);
          if (c.type === 'in') {
            const eqs = strs.map((v) => oe.expr.eq(Z3!.String.val(v)));
            if (eqs.length) this.solver.add(Z3!.Or(...eqs));
          } else {
            for (const v of strs) this.solver.add(oe.expr.neq(Z3!.String.val(v)));
          }
        } else if (oe.kind === 'free' && c.type === 'notin') {
          // An unbound operand is an otherwise-unconstrained string, and the
          // complement of a finite literal set is always non-empty, so a
          // negated membership over it is satisfiable by construction and
          // interacts with no other modelled constraint. Nothing is asserted;
          // the constraint still counts, so the alternative is not UNKNOWN.
          this.byConstruction += 1;
          this.reasons.push(`negated membership on unbound operand ${JSON.stringify(c.op)}: satisfiable by construction (finite set complement)`);
        } else {
          this.reasons.push(`membership on non-string operand ignored: ${JSON.stringify(c.op)}`);
        }
        continue;
      }
      if (c.type === 'strpred' || c.type === 'regex') {
        this.addStrPred(c);
        continue;
      }
      this.addCmp(c.lo, c.op, c.ro, c.line);
    }
  }

  private addCmp(lo: Operand, op: string, ro: Operand, line: string): void {
    // presence via != null / == null on a value operand
    for (const [side, other] of [[lo, ro], [ro, lo]] as [Operand, Operand][]) {
      const sk = this.valueKeyOf(side);
      if (sk !== null && other.kind === 'lit' && other.lit.t === 'null') {
        this.solver.add(this.pvar(sk).eq(Z3!.Bool.val(op === '!=')));
        return;
      }
    }
    let loE = this.operandExpr(lo);
    let roE = this.operandExpr(ro);
    // numeric comparison with arithmetic on either side is handled by
    // parseLine only for atomic operands; free operands become int vars,
    // except against a string operand, where the free value is being used
    // as a string in this comparison and becomes a string var instead
    // (either coercion is an over-approximation of the unbound value).
    if (loE.kind === 'free') {
      loE = roE.kind === 'str'
        ? { kind: 'str', expr: this.svar(`free:${loE.key}`) }
        : { kind: 'int', expr: this.ivar(`free:${loE.key}`) };
    }
    if (roE.kind === 'free') {
      roE = loE.kind === 'str'
        ? { kind: 'str', expr: this.svar(`free:${roE.key}`) }
        : { kind: 'int', expr: this.ivar(`free:${roE.key}`) };
    }
    const loVk = this.valueKeyOf(lo);
    const roVk = this.valueKeyOf(ro);
    if (loE.kind === 'str' && loVk !== null) this.checkPropertyExists(loVk);
    if (roE.kind === 'str' && roVk !== null) this.checkPropertyExists(roVk);
    if (loE.kind === 'str' && roE.kind === 'str') {
      if (loVk !== null) {
        this.solver.add(this.pvar(loVk).eq(Z3!.Bool.val(true)));
      }
      if (roVk !== null) {
        this.solver.add(this.pvar(roVk).eq(Z3!.Bool.val(true)));
      }
      if (lo.kind === 'value' && ro.kind === 'lit' && ro.lit.t === 'str') {
        this.noteEnumOutside(lo.key, [ro.lit.v]);
      }
      if (ro.kind === 'value' && lo.kind === 'lit' && lo.lit.t === 'str') {
        this.noteEnumOutside(ro.key, [lo.lit.v]);
      }
      if (op === '==') this.solver.add(loE.expr.eq(roE.expr));
      else if (op === '!=') this.solver.add(loE.expr.neq(roE.expr));
      else this.reasons.push(`string ordering comparison not modelled: ${line}`);
      return;
    }
    if (loE.kind === 'bool' || roE.kind === 'bool') {
      // bool-valued key: use bool var keyed by the value operand
      const key = this.valueKeyOf(lo) ?? this.valueKeyOf(ro);
      if (key === null) return;
      const bv = this.bvar(key);
      const lit = loE.kind === 'bool' ? loE.expr : roE.kind === 'bool' ? roE.expr : null;
      if (lit === null) return;
      if (op === '==') this.solver.add(bv.eq(lit));
      else if (op === '!=') this.solver.add(bv.neq(lit));
      this.solver.add(this.pvar(key).eq(Z3!.Bool.val(true)));
      return;
    }
    if (loE.kind === 'int' && roE.kind === 'int') {
      const le = loE.expr;
      const reExpr = roE.expr;
      if (op === '==') this.solver.add(le.eq(reExpr));
      else if (op === '!=') this.solver.add(le.neq(reExpr));
      else if (op === '<') this.solver.add(le.lt(reExpr));
      else if (op === '<=') this.solver.add(le.le(reExpr));
      else if (op === '>') this.solver.add(le.gt(reExpr));
      else if (op === '>=') this.solver.add(le.ge(reExpr));
      return;
    }
    this.reasons.push(`comparison not modelled: ${line}`);
  }
}

// arithmetic lines: parse `A < B + 30` style where operands are idents bound
// to numeric descriptors. Handled by a second pass in extract(): lines whose
// comparison sides are not atomic are retried with the linear parser.
const TOKEN_RE = /\d+|[A-Za-z_][\w.\[\]]*|[+\-()]/g;

function linearExpr(expr: string, alt: Alternative, model: Z3Model): ArithExpr | null {
  const tokens = expr.match(TOKEN_RE) ?? [];
  if (tokens.join('').replace(/ /g, '') !== expr.replace(/ /g, '')) return null;
  let pos = 0;

  const peek = (): string | null => (pos < tokens.length ? tokens[pos] : null);

  function parseExpr(): ArithExpr | null {
    let v = parseTerm();
    if (v === null) return null;
    while (peek() === '+' || peek() === '-') {
      const oper = tokens[pos];
      pos += 1;
      const w = parseTerm();
      if (w === null) return null;
      v = oper === '+' ? v.add(w) : v.sub(w);
    }
    return v;
  }

  function parseTerm(): ArithExpr | null {
    const t = peek();
    if (t === null) return null;
    if (t === '-') {
      pos += 1;
      const v = parseTerm();
      return v === null ? null : v.neg();
    }
    if (t === '(') {
      pos += 1;
      const v = parseExpr();
      if (peek() === ')') pos += 1;
      return v;
    }
    pos += 1;
    if (/^\d+$/.test(t)) return Z3!.Int.val(parseInt(t, 10));
    const op = alt.resolveOperand(t);
    if (op === null) return model.ivar(`free:${t}`);
    if (op.kind === 'num') return model.ivar(op.key);
    if (op.kind === 'value') return model.ivar(`numof:${op.key}`);
    if (op.kind === 'lit') return model.ivar(`free:${JSON.stringify(op.lit)}`);
    return model.ivar(`free:${alt.operandId(op)}`);
  }

  const v = parseExpr();
  if (pos !== tokens.length) return null;
  return v;
}

/** All operand ids in an operand tree, including split-def sources. */
function operandIdsDeep(alt: Alternative, op: Operand, into: Set<string>): void {
  into.add(alt.operandId(op));
  if (op.kind === 'lower') operandIdsDeep(alt, op.source, into);
  if (op.kind === 'split') {
    const def = alt.splitDefs.get(op.defId);
    if (def) operandIdsDeep(alt, def.source, into);
  }
}

function opHasRiskyLower(alt: Alternative, op: Operand, directNonAscii: Set<string>): boolean {
  if (op.kind === 'lower') {
    return directNonAscii.has(alt.operandId(op.source))
      || opHasRiskyLower(alt, op.source, directNonAscii);
  }
  if (op.kind === 'split') {
    const def = alt.splitDefs.get(op.defId);
    return def ? opHasRiskyLower(alt, def.source, directNonAscii) : false;
  }
  return false;
}

/**
 * lower() is modelled as ASCII case folding (see Z3Model.lowerExpr). That
 * model is an over-approximation of the real lower() image, which is sound
 * for this scanner UNLESS the lower() source is also pinned directly by a
 * non-ASCII literal: a value like "ẞ" folds to "ß" under the real lower()
 * but is the identity under ASCII folding, so a direct non-ASCII constraint
 * and a lower() constraint on the same source could combine into a false
 * UNSAT. Drop the lower-derived constraints in that case (they go back to
 * ignored, with a note) instead of risking a false DEAD.
 */
function dropRiskyLower(alt: Alternative): void {
  const direct = new Set<string>();
  const note = (op: Operand, lits: (string | null)[]): void => {
    if (op.kind === 'lower') return;
    if (lits.some((l) => l !== null && !isAscii(l))) operandIdsDeep(alt, op, direct);
  };
  for (const c of alt.constraints) {
    if (c.type === 'cmp') {
      note(c.lo, [c.ro.kind === 'lit' && c.ro.lit.t === 'str' ? (c.ro.lit.v as string) : null]);
      note(c.ro, [c.lo.kind === 'lit' && c.lo.lit.t === 'str' ? (c.lo.lit.v as string) : null]);
    } else if (c.type === 'in' || c.type === 'notin') {
      note(c.op, c.vals.map((v) => (v.t === 'str' ? (v.v as string) : null)));
    } else if (c.type === 'strpred') {
      note(c.op, [c.arg]);
    } else if (c.type === 'regex') {
      note(c.op, [c.pattern]);
    }
  }
  if (direct.size === 0) return;
  const kept: Constraint[] = [];
  let dropped = 0;
  for (const c of alt.constraints) {
    const ops: Operand[] = c.type === 'cmp' ? [c.lo, c.ro] : c.type === 'present' ? [] : [c.op];
    if (ops.some((o) => opHasRiskyLower(alt, o, direct))) {
      dropped += 1;
      if (c.type !== 'present') alt.ignored.push(c.line);
    } else {
      kept.push(c);
    }
  }
  if (dropped > 0) {
    alt.constraints.splice(0, alt.constraints.length, ...kept);
    alt.notes.push(`lower() not modelled in ${dropped} constraint(s): the lower() source is also `
      + 'constrained by a non-ASCII literal, where the ASCII case-folding model could interact unsoundly');
  }
}

/** Does this operand involve a split() element or lower() transformation? */
function operandHasTransform(op: Operand): boolean {
  if (op.kind === 'split' || op.kind === 'lower') return true;
  if (op.kind === 'num' && op.key.startsWith('splitcount:')) return true;
  return false;
}

function isTransformDerived(c: Constraint): boolean {
  if (c.type === 'cmp') return operandHasTransform(c.lo) || operandHasTransform(c.ro);
  if (c.type === 'present') return false;
  return operandHasTransform(c.op);
}

export function extractAlternative(
  body: string[],
  schemas: Map<string, TypeSchema>,
  setConsts: Map<string, Literal['v'][]> = new Map(),
  keyFn: (key: string) => string = (k) => k,
): { alt: Alternative; model: Z3Model; baseModel: Z3Model; baseCount: number; ignored: string[] } {
  const alt = new Alternative(setConsts);
  const deferred: string[] = [];
  for (const line of body) {
    const before = alt.ignored.length;
    alt.parseLine(line);
    if (alt.ignored.length > before) deferred.push(line);
  }
  dropRiskyLower(alt);
  const model = new Z3Model(schemas, varTypesOf(body), keyFn, alt.splitDefs);
  model.add(alt);
  // The base model holds only the constraints that do not derive from a
  // split()/lower() transformation. It exists because the string solver can
  // time out on transformation-heavy constraint sets (26-deep replaceAll
  // chains, split decompositions): the verdict logic in checkRule consults
  // the base model first, and both of its decisive answers are sound for
  // the full set — SAT of a subset is this scanner's usual over-approximate
  // SAT, and UNSAT of a subset implies UNSAT of the whole. The full model
  // is only needed when the base set is empty or itself undecided, which
  // is exactly where the transformation modelling adds verdicts.
  const baseModel = new Z3Model(schemas, varTypesOf(body), keyFn, alt.splitDefs);
  baseModel.add(alt, (c) => !isTransformDerived(c));
  const baseCount = alt.constraints.filter((c) => !isTransformDerived(c)).length;
  // retry deferred lines as linear-arithmetic comparisons
  const stillIgnored: string[] = [];
  for (const line of deferred) {
    const m = /^(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$/.exec(line);
    let done = false;
    if (m) {
      const le = linearExpr(m[1], alt, model);
      const reExpr = linearExpr(m[3], alt, model);
      if (le !== null && reExpr !== null) {
        const oper = m[2];
        if (oper === '==') model.solver.add(le.eq(reExpr));
        else if (oper === '!=') model.solver.add(le.neq(reExpr));
        else if (oper === '<') model.solver.add(le.lt(reExpr));
        else if (oper === '<=') model.solver.add(le.le(reExpr));
        else if (oper === '>') model.solver.add(le.gt(reExpr));
        else if (oper === '>=') model.solver.add(le.ge(reExpr));
        done = true;
      }
    }
    if (!done) stillIgnored.push(line);
  }
  return { alt, model, baseModel, baseCount, ignored: stillIgnored };
}

// ------------------------------------------------------------------ rules ----
interface AltResult {
  verdict: string;
  n_constraints: number;
  n_formulas: number;
  n_by_construction: number;
  ignored_lines: string[];
  notes: string[];
  model: string | null;
}

interface BlockResult {
  block: number;
  verdict: string;
  alternatives: AltResult[];
}

interface RuleResult {
  rule: string;
  verdict: string;
  blocks: BlockResult[];
  dir?: string;
}

async function checkRule(ruleDir: string, schemas: Map<string, TypeSchema>): Promise<RuleResult> {
  const rego = fs.readFileSync(path.join(ruleDir, 'rule.rego'), 'utf8');
  const { blocks, setConsts } = parseRego(rego);
  const helpers = new Map<string, Block[]>();
  const violations: Block[] = [];
  for (const b of blocks) {
    if (b.name === 'violation') {
      violations.push(b);
    } else {
      if (!helpers.has(b.name)) helpers.set(b.name, []);
      helpers.get(b.name)!.push(b);
    }
  }
  const blockResults: BlockResult[] = [];
  for (let vi = 0; vi < violations.length; vi++) {
    const { alts, notes } = expandAlternatives(violations[vi].body, helpers, setConsts);
    const altResults: AltResult[] = [];
    for (const body of alts) {
      const { alt, model, baseModel, baseCount, ignored } = extractAlternative(body, schemas, setConsts);
      // Two-tier check (see extractAlternative): the base model (no
      // split()/lower()-derived constraints) decides whenever it can;
      // the full model is consulted only when the base set is empty or
      // the base check itself is undecided.
      let used = model;
      let res: 'sat' | 'unsat' | 'unknown' | null = null;
      let tierNote: string | null = null;
      if (baseCount > 0 && baseCount < alt.constraints.length) {
        const baseRes = await baseModel.solver.check();
        if (baseRes === 'sat' || baseRes === 'unsat') {
          used = baseModel;
          res = baseRes;
          tierNote = 'verdict decided by the non-split/lower constraint subset '
            + '(sound for the full set: subset SAT is the usual over-approximation, subset UNSAT implies full UNSAT)';
        }
      }
      if (res === null) {
        used = model;
        res = await model.solver.check();
      }
      const solverNotes: string[] = [];
      if (tierNote !== null) solverNotes.push(tierNote);
      if (res === 'unknown') {
        try {
          solverNotes.push(`solver returned unknown: ${used.solver.reasonUnknown()}`);
        } catch {
          solverNotes.push('solver returned unknown');
        }
      }
      let verdict = res === 'sat' ? 'SAT' : res === 'unsat' ? 'UNSAT' : 'UNKNOWN';
      if (verdict === 'SAT' && used.formulas.length + used.byConstruction === 0) {
        // Nothing was actually modelled: a constraint that fails to encode
        // (e.g. a string-vs-number comparison) counts as a constraint but
        // asserts no formula, and an empty solver is trivially SAT without
        // proving anything. Report UNKNOWN, never SAT. The criterion is the
        // formula count plus the constraints proven satisfiable by
        // construction (negated membership over an unbound operand asserts
        // no formula either, but IS a proof), not the constraint count:
        // pf-s3express-bucket-zone-mismatch has 1 constraint and 0 formulas
        // and was reported SAT.
        verdict = 'UNKNOWN';
      }
      let modelStr: string | null = null;
      if (verdict === 'SAT' && used.formulas.length + used.byConstruction > 0) {
        try {
          modelStr = String(used.solver.model());
        } catch {
          modelStr = null;
        }
      }
      altResults.push({
        verdict,
        n_constraints: alt.constraints.length,
        n_formulas: used.formulas.length,
        n_by_construction: used.byConstruction,
        ignored_lines: ignored,
        notes: [...notes, ...alt.notes, ...used.reasons, ...solverNotes],
        model: modelStr,
      });
    }
    let bverdict: string;
    if (altResults.length && altResults.every((a) => a.verdict === 'UNSAT')) bverdict = 'DEAD';
    else if (altResults.some((a) => a.verdict === 'SAT')) bverdict = 'SAT';
    else bverdict = 'UNKNOWN';
    blockResults.push({ block: vi, verdict: bverdict, alternatives: altResults });
  }
  let verdict: string;
  if (blockResults.length && blockResults.every((b) => b.verdict === 'DEAD')) verdict = 'DEAD';
  else if (blockResults.some((b) => b.verdict === 'SAT')) verdict = 'SAT';
  else verdict = 'UNKNOWN';
  return { rule: path.basename(ruleDir), verdict, blocks: blockResults };
}

// ------------------------------------------------------------------ main -----
const ROOT = path.join(HERE, '..');

// 既定の正解検証セット: fail テンプレートで発火が確認できているライフサイクル系。
const DEFAULT_SCANS: [string, string][] = [[path.join(ROOT, 'rules', 's3'), 'pf-s3-lifecycle-*']];
const SAMPLE_SCANS: [string, string][] = [[path.join(HERE, 'satisfiability-samples'), 'pf-synthetic-*']];

// --self-test の期待値。SAT は過大近似の上の判定なので、ライフサイクル系は
// 「DEAD でないこと」に加えて内訳（SAT 17 / UNKNOWN 0）まで固定する。
// 件数は現在のライフサイクル系インベントリ（17 件）に追随する: 元の 14 件に
// #507 で実機検証済みの 3 件（abort-mpu-days-positive / date-order /
// object-size-min）が増えた分で、3 件とも SAT が正解。
// UNKNOWN は 0 件。かつて唯一の UNKNOWN だった pf-s3-lifecycle-date-midnight-utc は、
// 条件の本体である否定 endswith（"T00:00:00Z" / "T00:00:00.000Z" で終わらない）を
// 文字列述語として正確に写せるようになったため SAT になった。真夜中でない日付
// （例: 2030-01-01T01:00:00Z）が発火の実例になるので SAT が正解であり、判定を
// 弱めた結果ではない（述語を読めずに落としていたのを、読んで写すようにした）。
const EXPECTED_LIFECYCLE = { SAT: 17, UNKNOWN: 0, DEAD: 0 };
const EXPECTED_UNKNOWN = new Set<string>();

function fnmatchToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\\\*/g, '.*').replace(/\\\?/g, '.');
  return new RegExp(`^${escaped}$`);
}

async function runScans(scans: [string, string][]): Promise<{ results: RuleResult[]; source: string }> {
  const { schemas, source } = loadSchemas();
  const results: RuleResult[] = [];
  for (const [parent, pattern] of scans) {
    const re = fnmatchToRegExp(pattern);
    const names = fs.readdirSync(parent).filter((n) => re.test(n)).sort();
    for (const name of names) {
      const d = path.join(parent, name);
      if (fs.existsSync(path.join(d, 'rule.rego'))) {
        const r = await checkRule(d, schemas);
        r.dir = d;
        results.push(r);
      }
    }
  }
  return { results, source };
}

async function selfTest(): Promise<number> {
  if (Z3 === null) {
    console.error('satisfiability-scan --self-test: z3-solver could not be initialised');
    return 1;
  }
  const { results } = await runScans([...DEFAULT_SCANS, ...SAMPLE_SCANS]);
  const byName = new Map(results.map((r) => [r.rule, r.verdict]));
  const failures: string[] = [];

  const lifecycle = new Map([...byName].filter(([k]) => k.startsWith('pf-s3-lifecycle-')));
  if (lifecycle.size !== 17) failures.push(`expected 17 lifecycle rules, got ${lifecycle.size}`);
  const counts = { SAT: 0, UNKNOWN: 0, DEAD: 0 };
  for (const v of lifecycle.values()) {
    if (v === 'SAT' || v === 'UNKNOWN' || v === 'DEAD') counts[v] += 1;
  }
  if (counts.SAT !== EXPECTED_LIFECYCLE.SAT || counts.UNKNOWN !== EXPECTED_LIFECYCLE.UNKNOWN || counts.DEAD !== EXPECTED_LIFECYCLE.DEAD) {
    failures.push(`lifecycle verdicts ${JSON.stringify(counts)}, expected ${JSON.stringify(EXPECTED_LIFECYCLE)}`);
  }
  const unknown = new Set([...lifecycle].filter(([, v]) => v === 'UNKNOWN').map(([k]) => k));
  if (unknown.size !== EXPECTED_UNKNOWN.size || ![...unknown].every((k) => EXPECTED_UNKNOWN.has(k))) {
    failures.push(`lifecycle UNKNOWN set ${JSON.stringify([...unknown].sort())}, expected ${JSON.stringify([...EXPECTED_UNKNOWN].sort())}`);
  }
  for (const [name, verdict] of [...byName].sort()) {
    if (name.startsWith('pf-synthetic-dead-') && verdict !== 'DEAD') {
      failures.push(`MISS: ${name} expected DEAD, got ${verdict}`);
    }
    if (name.startsWith('pf-synthetic-live-') && verdict !== 'SAT') {
      failures.push(`MISS: ${name} expected SAT, got ${verdict}`);
    }
  }

  if (failures.length) {
    console.log('satisfiability-scan --self-test FAILED:');
    for (const f of failures) console.log(' -', f);
    return 1;
  }
  const nDeadSamples = [...byName.keys()].filter((k) => k.startsWith('pf-synthetic-dead-')).length;
  const nLiveSamples = [...byName.keys()].filter((k) => k.startsWith('pf-synthetic-live-')).length;
  console.log(`satisfiability-scan --self-test OK: lifecycle ${JSON.stringify(counts)} `
    + `(UNKNOWN = ${JSON.stringify([...EXPECTED_UNKNOWN].sort())}), synthetic dead ${nDeadSamples}/${nDeadSamples} DEAD, synthetic live ${nLiveSamples}/${nLiveSamples} SAT`);
  return 0;
}

async function main(): Promise<number> {
  const argv = process.argv.slice(2);
  const scanArgs: string[] = [];
  const globArgs: string[] = [];
  let samples = false;
  let selfTestFlag = false;
  let out = path.join(ROOT, 'bench', 'out', 'satisfiability.jsonl');
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    // projen タスク経由（`npx projen satisfiability-scan -- ...`）では区切りの
    // `--` がそのまま渡ってくるので読み飛ばす（reference-sweep の作法）。
    if (a === '--') continue;
    if (a === '--self-test') selfTestFlag = true;
    else if (a === '--samples') samples = true;
    else if (a === '--scan' && i + 1 < argv.length) scanArgs.push(argv[++i]);
    else if (a === '--glob' && i + 1 < argv.length) globArgs.push(argv[++i]);
    else if (a === '--out' && i + 1 < argv.length) out = argv[++i];
    else {
      console.error(`satisfiability-scan: unknown argument ${a}`);
      return 2;
    }
  }

  await initZ3();

  if (selfTestFlag) return selfTest();
  if (Z3 === null) {
    // redundancy-scan がエンジンを解決できないときに倣い、報告系は落とさない。
    console.error('satisfiability-scan: z3-solver could not be initialised; skipping');
    return 0;
  }
  if (scanArgs.length !== globArgs.length) {
    console.error('satisfiability-scan: --scan and --glob must be given in pairs');
    return 2;
  }
  let scans: [string, string][] = scanArgs.length
    ? scanArgs.map((s, i) => [s, globArgs[i]] as [string, string])
    : [...DEFAULT_SCANS];
  if (samples) scans = [...scans, ...SAMPLE_SCANS];
  const { results, source } = await runScans(scans);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, results.map((r) => JSON.stringify(r)).join('\n') + (results.length ? '\n' : ''));
  for (const r of results) {
    const nIgn = r.blocks.reduce((sum, b) => sum + b.alternatives.reduce((s2, a) => s2 + a.ignored_lines.length, 0), 0);
    console.log(`${r.verdict.padEnd(8)} ${r.rule}  (blocks=${r.blocks.length}, ignored_lines=${nIgn})`);
  }
  const dead = results.filter((r) => r.verdict === 'DEAD').map((r) => r.rule);
  console.log(`\ntotal=${results.length} dead=${dead.length} [${dead.map((d) => `'${d}'`).join(', ')}]`);
  console.log(`enum source: ${source}`);
  console.log(`wrote ${out}`);
  return 0;
}

// crossrule-scan から import される場合は実行しない。
if (require.main === module) {
  main().then(
    (code) => process.exit(code),
    (err) => {
      console.error(err);
      process.exit(1);
    },
  );
}
