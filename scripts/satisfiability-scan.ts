/**
 * ルールの発火可能性（satisfiability）の検知。いわゆる dead rule —— 条件が構造的に
 * 矛盾していて、どんなテンプレートでも絶対に発火しない violation ブロック —— を探す。
 *
 * 各 violation ブロックから、モデル化できる形の条件だけを抜き出して Z3 に渡し、
 * 全ての選択肢が UNSAT のときだけ DEAD とする。ヘルパーは同一ファイル内定義に
 * 加え rules/_lib の定義も汎用展開する（フェーズ4）: 値関数・述語・部分集合・
 * リソース集合定数・有限テーブル・内包表記コレクションを、引数置換と
 * ローカル変数の alpha リネーム付きで選択肢に展開する。展開上限を超える場合は
 * 選択肢を切り捨てず、その展開自体を見送る（切り捨ては偽 DEAD を生む）。
 * SAT は「モデル化できた部分に矛盾がない」であって完全な証明ではない（過大近似）:
 * モデル化できない行は無視して ignored_lines に数える。存在条件ヘルパー
 * （_pf_*_has / _pf_*_absent 等）の否定は、純粋な存在/不在原子の形の場合に限り
 * 反転原子として写す（Rego の失敗は「条件が偽」と「未定義」の両方を含むため、
 * 一般の否定ヘルパー展開は過小近似になり偽 DEAD を生む）。被覆ヘルパーのような
 * 存在量化の否定（「条件を満たすリソースが存在しない」）は写さず ignored に残す:
 * リソースタイプ全体の不在として写すのは実物より強い条件だからである。
 * リソース存在・反復存在・論理 ID・束縛の存在含意のような自明な原子は weak 式
 * として数え、それだけでは「モデル化済み」にしない（判定を甘くしないため）。
 * 式を 1 つも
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
    let inRaw = false;
    let i = 0;
    while (i < line.length) {
      const c = line[i];
      if (inRaw) {
        // Raw strings (`...`) may contain # and quotes: neither starts
        // a comment nor a string. Without this, a regex.replace helper
        // with a `#...` pattern truncated the line mid-raw-string and
        // the body collector swallowed the rest of the file (the
        // appsync schema rules lost their violation block entirely).
        buf.push(c);
        if (c === '`') inRaw = false;
      } else if (inStr) {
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
        } else if (c === '`') {
          inRaw = true;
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
  readonly params: string[]; // formal parameter patterns (helpers)
  readonly body: string[]; // statement lines
  /** Function clauses: the returned expression text. */
  readonly returnExpr?: string;
  /** Partial-set clauses: the element expression text. */
  readonly containsExpr?: string;
}

/**
 * A constant value the scanner can evaluate statically: literal scalars,
 * arrays, sets, objects (tables), and resource-set constants
 * (`_pf_x := resources_of_type("T")`). Anything else (comprehensions,
 * helper calls, unions of partial sets) stays as expression text in
 * constExprs and is expanded textually where a witness is needed.
 */
export type ConstValue =
  | { readonly t: 'scalar'; readonly v: Literal['v'] | number }
  | { readonly t: 'array'; readonly items: ConstValue[] }
  | { readonly t: 'set'; readonly items: ConstValue[] }
  | { readonly t: 'object'; readonly entries: [string, ConstValue][] }
  | { readonly t: 'resources'; readonly rtype: string };

/** Definitions available to expansion/extraction: _lib merged with the rule file. */
export interface ScanContext {
  readonly helpers: Map<string, Block[]>;
  readonly consts: Map<string, ConstValue>;
  readonly constExprs: Map<string, string>;
}

export interface ParsedRego {
  blocks: Block[];
  setConsts: Map<string, Literal['v'][]>;
  consts: Map<string, ConstValue>;
  constExprs: Map<string, string>;
}

/** Net bracket-depth change of a text fragment, ignoring string contents. */
function bracketDelta(s: string): number {
  let depth = 0;
  let inStr = false;
  let inRaw = false;
  for (let i = 0; i < s.length; i++) {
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
    }
  }
  return depth;
}

/** Split at the first top-level occurrence of sep (outside brackets/strings). */
function splitTopOnce(s: string, sep: string): [string, string] | null {
  let depth = 0;
  let inStr = false;
  let inRaw = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inStr) {
      if (c === '\\') i += 1;
      else if (c === '"') inStr = false;
      continue;
    }
    if (inRaw) {
      if (c === '`') inRaw = false;
      continue;
    }
    if (c === '"') { inStr = true; continue; }
    if (c === '`') { inRaw = true; continue; }
    if (c === '(' || c === '[' || c === '{') depth += 1;
    else if (c === ')' || c === ']' || c === '}') depth -= 1;
    else if (depth === 0 && s.startsWith(sep, i)) {
      return [s.slice(0, i), s.slice(i + sep.length)];
    }
  }
  return null;
}

/**
 * Split a block body into statements. Lines are joined while brackets are
 * open (comprehensions, object literals, every-blocks stay one statement,
 * so a universal's inner conditions are never mistaken for positive
 * conditions) or while a line ends with an operator. Top-level semicolons
 * separate statements.
 */
function splitStatements(rawLines: string[]): string[] {
  const stmts: string[] = [];
  let buf = '';
  let depth = 0;
  const flush = (): void => {
    for (const part of splitTop(buf, ';')) {
      const t = part.trim();
      if (t) stmts.push(t);
    }
    buf = '';
  };
  for (const raw of rawLines) {
    const line = raw.trim();
    if (!line) continue;
    if (buf) {
      // Lines that continue an expression (trailing comma/operator, or a
      // closing bracket) join with a space; lines that start a new
      // statement inside a comprehension/every-block join with ';' so the
      // inner statements stay separable when the comprehension is expanded.
      const prev = buf.trimEnd();
      const continues = /(?:,|:=|==|!=|<=|>=|<|>|\+|-|\*|\/|%|\||\(|\[|\{|\.)$/.test(prev)
        || /^[)\]},]/.test(line);
      buf = continues ? `${buf} ${line}` : `${buf}; ${line}`;
    } else {
      buf = line;
    }
    depth += bracketDelta(line);
    if (depth <= 0 && !/(?:,|:=|==|!=|<=|>=|<|>|\+|-|\*|\/|%|\||\belse|\bin|\bif)$/.test(line)) {
      flush();
      depth = 0;
    }
  }
  if (buf) flush();
  return stmts;
}

function constKey(v: ConstValue): string {
  return JSON.stringify(v);
}

/**
 * Is this bracket inner text a comprehension (`elem | body`)? A table
 * entry whose value is a union (`"k": _pf_a | _pf_b`) also has a
 * top-level pipe, but the literal key before it gives it away; an object
 * comprehension's key is an expression, not a string literal.
 */
function isComprehensionInner(inner: string): boolean {
  const pipe = splitTopOnce(inner, '|');
  if (!pipe) return false;
  const before = pipe[0];
  if (splitTop(before).length > 1) return false;
  if (/^\s*"(?:[^"\\]|\\.)*"\s*:/.test(before)) return false;
  return true;
}

/** Evaluate a constant expression against already-known constants, or null. */
function parseConstExpr(
  exprRaw: string,
  consts: Map<string, ConstValue>,
  depth = 0,
): ConstValue | null {
  if (depth > 8) return null;
  const expr = exprRaw.trim();
  const lit = parseLiteral(expr);
  if (lit) return { t: 'scalar', v: lit.v };
  if (/^-?\d+\.\d+$/.test(expr)) return { t: 'scalar', v: parseFloat(expr) };
  const rt = /^resources_of_type\(\s*"([^"]+)"\s*\)$/.exec(expr);
  if (rt) return { t: 'resources', rtype: rt[1] };
  const sprintfVal = evalSprintfText(expr);
  if (sprintfVal !== null) return { t: 'scalar', v: sprintfVal };
  // union of set constants: A | B (comprehension pipes are inside brackets)
  const unionParts = splitTop(expr, '|');
  if (unionParts.length > 1) {
    const items: ConstValue[] = [];
    const seen = new Set<string>();
    for (const part of unionParts) {
      const v = parseConstExpr(part, consts, depth + 1);
      if (!v || v.t !== 'set') return null;
      for (const item of v.items) {
        const k = constKey(item);
        if (!seen.has(k)) { seen.add(k); items.push(item); }
      }
    }
    return { t: 'set', items };
  }
  if (expr.startsWith('(') && expr.endsWith(')') && scanParen(expr, 0) === expr.length - 1) {
    return parseConstExpr(expr.slice(1, -1), consts, depth + 1);
  }
  if (expr.startsWith('[') && expr.endsWith(']') && scanParen(expr, 0) === expr.length - 1) {
    const inner = expr.slice(1, -1).trim();
    if (inner === '') return { t: 'array', items: [] };
    if (isComprehensionInner(inner)) return null; // comprehension
    const items: ConstValue[] = [];
    for (const part of splitTop(inner)) {
      const v = parseConstExpr(part, consts, depth + 1);
      if (v === null) return null;
      items.push(v);
    }
    return { t: 'array', items };
  }
  if (expr.startsWith('{') && expr.endsWith('}') && scanParen(expr, 0) === expr.length - 1) {
    const inner = expr.slice(1, -1).trim();
    if (inner === '') return { t: 'object', entries: [] };
    if (isComprehensionInner(inner)) return null; // comprehension
    const parts = splitTop(inner);
    const entries: [string, ConstValue][] = [];
    let isObject = true;
    for (const part of parts) {
      const kv = splitTopOnce(part, ':');
      if (!kv) { isObject = false; break; }
      const keyLit = parseLiteral(kv[0].trim());
      const key = keyLit && keyLit.t === 'str' ? keyLit.v
        : /^[A-Za-z_]\w*$/.test(kv[0].trim()) ? kv[0].trim() : null;
      if (key === null) { isObject = false; break; }
      const v = parseConstExpr(kv[1], consts, depth + 1);
      if (v === null) return null;
      entries.push([key, v]);
    }
    if (isObject) return { t: 'object', entries };
    const items: ConstValue[] = [];
    for (const part of parts) {
      const v = parseConstExpr(part, consts, depth + 1);
      if (v === null) return null;
      items.push(v);
    }
    return { t: 'set', items };
  }
  // constant reference, field access, index access
  const ref = /^(_pf_\w+)((?:\.[A-Za-z_]\w*|\[[^\]]+\])*)$/.exec(expr);
  if (ref) {
    let v: ConstValue | null = consts.get(ref[1]) ?? null;
    if (v === null) return null;
    const suffix = ref[2];
    const segRe = /\.([A-Za-z_]\w*)|\[([^\]]+)\]/g;
    let sm: RegExpExecArray | null;
    while ((sm = segRe.exec(suffix)) !== null) {
      const cur: ConstValue = v;
      if (sm[1] !== undefined) {
        if (cur.t !== 'object') return null;
        const entry: [string, ConstValue] | undefined =
          cur.entries.find(([k]) => k === sm![1]);
        if (!entry) return null;
        v = entry[1];
      } else {
        const idxLit = parseLiteral(sm[2].trim());
        if (!idxLit) return null;
        if (cur.t === 'object' && idxLit.t === 'str') {
          const entry: [string, ConstValue] | undefined =
            cur.entries.find(([k]) => k === idxLit.v);
          if (!entry) return null;
          v = entry[1];
        } else if (cur.t === 'array' && idxLit.t === 'int') {
          if (idxLit.v < 0 || idxLit.v >= cur.items.length) return null;
          v = cur.items[idxLit.v];
        } else {
          return null;
        }
      }
    }
    return v;
  }
  return null;
}

/** Render a constant value back to Rego expression text. */
function constToExpr(v: ConstValue): string {
  switch (v.t) {
    case 'scalar':
      return typeof v.v === 'string' ? JSON.stringify(v.v) : String(v.v);
    case 'array':
      return `[${v.items.map(constToExpr).join(', ')}]`;
    case 'set':
      return `{${v.items.map(constToExpr).join(', ')}}`;
    case 'object':
      return `{${v.entries.map(([k, val]) => `${JSON.stringify(k)}: ${constToExpr(val)}`).join(', ')}}`;
    case 'resources':
      return `resources_of_type(${JSON.stringify(v.rtype)})`;
    default:
      return 'null';
  }
}

/** Collect a `{ ... }` body starting after the opening brace line. */
function collectBody(
  lines: string[],
  start: number,
  initial?: string,
): { body: string[]; next: number; elseHeader: string | null } {
  const rawBody: string[] = initial !== undefined && initial.trim() !== '' ? [initial] : [];
  let bdepth = 1;
  let i = start;
  let elseHeader: string | null = null;
  while (i < lines.length && bdepth > 0) {
    const l = lines[i];
    i += 1;
    if (bdepth === 1 && /^\}\s*else\b/.test(l.trim())) {
      const elseM = /^\}\s*else\b(.*)$/.exec(l.trim());
      if (elseM) elseHeader = `else ${elseM[1].trim()}`.trim();
      break;
    }
    const d = bracketDelta(l);
    if (bdepth + d === 0) break;
    bdepth += d;
    rawBody.push(l);
  }
  return { body: splitStatements(rawBody), next: i, elseHeader };
}

/**
 * Parse a Rego file into definition clauses and constants. Handles the
 * shapes the rule pack actually uses: violation blocks, predicates,
 * functions (return expression captured), partial sets (element expression
 * captured), constants (literal sets/tables/arrays evaluated, everything
 * else kept as expression text), one-line definitions, and else chains
 * (an else clause becomes an additional clause; dropping the negation of
 * the previous clause's condition is an over-approximation, the safe
 * direction for this scanner).
 */
export function parseRego(text: string): ParsedRego {
  const lines = stripComments(text).split('\n');
  const blocks: Block[] = [];
  const constExprs = new Map<string, string>();
  let i = 0;

  const isDefStart = (line: string): boolean =>
    /^(violation|_pf_\w+)\b/.test(line) && !line.startsWith(' ') && !line.startsWith('\t');

  while (i < lines.length) {
    const line = lines[i];
    if (!isDefStart(line)) { i += 1; continue; }
    // Collect the header: until a top-level `if {`, or until brackets are
    // balanced and the next non-blank line starts a new definition (or is
    // not indented continuation).
    const headerLines: string[] = [];
    let depth = 0;
    let hasBody = false;
    let firstBodyLine: string | undefined;
    while (i < lines.length) {
      const l = lines[i];
      // `... if {<tab>some name in ...`: first body statement on the
      // header line (the mTLS listener rules are written this way).
      const ifBraceInline = /^(.*\bif\s*\{)\s+(\S.*)$/.exec(l.trim());
      if (ifBraceInline && depth + bracketDelta(ifBraceInline[1]) === 1) {
        headerLines.push(ifBraceInline[1].trim());
        firstBodyLine = ifBraceInline[2].trim();
        i += 1;
        hasBody = true;
        break;
      }
      headerLines.push(l.trim());
      depth += bracketDelta(l);
      i += 1;
      if (depth === 1 && /\bif\s*\{\s*$/.test(l.trim())) { hasBody = true; break; }
      if (depth <= 0) {
        // look ahead: continuation lines are indented or start with an operator
        let j = i;
        while (j < lines.length && lines[j].trim() === '') j += 1;
        const next = j < lines.length ? lines[j] : '';
        const continues = next !== '' && !isDefStart(next)
          && (/^[ \t]/.test(next) || /^[|)\]},]/.test(next.trim()))
          && !/^(package|import)\b/.test(next.trim());
        const endsWithOp = /(?:,|:=|\||\+|-|\*|\/|%|\bcontains|\bif)$/.test(l.trim());
        if (!continues && !endsWithOp) break;
        if (j > i && !endsWithOp) break; // blank line ends a no-if definition
      }
    }
    // Join header lines, keeping ';' between statements inside a
    // comprehension return value (`{v | some it in ...; cond; v := ...}`)
    // so the comprehension body stays separable when it is unfolded as a
    // witness. Lines that continue an expression (trailing comma/operator
    // or a closing bracket next) join with a space, as in splitStatements.
    let header = '';
    for (const hl of headerLines) {
      if (!header) { header = hl; continue; }
      const prev = header.trimEnd();
      const continues = /(?:,|:=|==|!=|<=|>=|<|>|\+|-|\*|\/|%|\||\(|\[|\{|\.)$/.test(prev)
        || /^[)\]},]/.test(hl);
      header = continues ? `${header} ${hl}` : `${header}; ${hl}`;
    }
    header = header.replace(/\s+/g, ' ').trim();
    // Body lines (brace-depth tracked; nested every-blocks stay intact).
    let body: string[] = [];
    let elseHeader: string | null = null;
    if (hasBody) {
      const collected = collectBody(lines, i, firstBodyLine);
      body = collected.body;
      elseHeader = collected.elseHeader;
      i = collected.next;
    }
    const parsed = parseDefHeader(header, body);
    if (parsed === 'skip') continue;
    if ('constName' in parsed) {
      constExprs.set(parsed.constName, parsed.constExpr);
      continue;
    }
    blocks.push(parsed);
    // else chain: additional clause(s) with the else return/body.
    while (elseHeader !== null) {
      const eh: string = elseHeader;
      elseHeader = null;
      let elseBody: string[] = [];
      const ifBrace = /\bif\s*\{\s*$/.exec(eh);
      if (ifBrace) {
        const collected = collectBody(lines, i);
        elseBody = collected.body;
        elseHeader = collected.elseHeader;
        i = collected.next;
      }
      const elseParsed = parseElseHeader(eh, parsed, elseBody);
      if (elseParsed) blocks.push(elseParsed);
    }
  }

  const consts = evaluateConsts(constExprs, new Map());
  const setConsts = new Map<string, Literal['v'][]>();
  for (const [name, v] of consts) {
    if (v.t === 'set' && v.items.every((it) => it.t === 'scalar')) {
      setConsts.set(name, v.items.map((it) => (it as { v: Literal['v'] }).v));
    }
  }
  return { blocks, setConsts, consts, constExprs };
}

/** Evaluate constant expressions to a fixpoint over a base constant map. */
function evaluateConsts(
  constExprs: Map<string, string>,
  base: Map<string, ConstValue>,
): Map<string, ConstValue> {
  const consts = new Map(base);
  for (let round = 0; round < 8; round++) {
    let changed = false;
    for (const [name, expr] of constExprs) {
      if (consts.has(name)) continue;
      const v = parseConstExpr(expr, consts);
      if (v !== null) { consts.set(name, v); changed = true; }
    }
    if (!changed) break;
  }
  return consts;
}

type DefParse =
  | Block
  | { constName: string; constExpr: string }
  | 'skip';

/** Parse one definition header (with its body already collected). */
function parseDefHeader(header: string, body: string[]): DefParse {
  // Split a top-level ` if ` / trailing ` if {`: condition is a body block
  // (already collected) or a single expression statement.
  let head = header;
  let condBody = body;
  const ifBrace = /\s+if\s*\{\s*$/.exec(header);
  if (ifBrace) {
    head = header.slice(0, ifBrace.index).trim();
  } else {
    const ifSplit = splitTopOnce(header, ' if ');
    if (ifSplit) {
      head = ifSplit[0].trim();
      condBody = splitStatements([ifSplit[1].trim()]);
    }
  }
  if (/^violation\b/.test(head)) {
    return { name: 'violation', params: [], body: condBody };
  }
  const nameM = /^(_pf_\w+)\b/.exec(head);
  if (!nameM) return 'skip';
  const name = nameM[1];
  let rest = head.slice(name.length).trim();
  let params: string[] = [];
  let hasParams = false;
  if (rest.startsWith('(')) {
    const close = scanParen(rest, 0);
    if (close < 0) return 'skip';
    const inner = rest.slice(1, close).trim();
    params = inner === '' ? [] : splitTop(inner);
    hasParams = true;
    rest = rest.slice(close + 1).trim();
  }
  if (rest.startsWith('contains ')) {
    return { name, params, body: condBody, containsExpr: rest.slice('contains '.length).trim() };
  }
  if (rest.startsWith(':=')) {
    const returnExpr = rest.slice(2).trim();
    const hasIf = ifBrace !== null || splitTopOnce(header, ' if ') !== null;
    if (!hasParams && !hasIf) {
      return { constName: name, constExpr: returnExpr };
    }
    return { name, params, body: condBody, returnExpr };
  }
  if (rest === '') {
    return { name, params, body: condBody };
  }
  return 'skip';
}

/** An else clause: same name/params as the previous clause. */
function parseElseHeader(eh: string, prev: Block, elseBody: string[]): Block | null {
  let head = eh.replace(/^else\s*/, '').trim();
  let condBody = elseBody;
  const ifBrace = /\s+if\s*\{\s*$/.exec(head);
  if (ifBrace) {
    head = head.slice(0, ifBrace.index).trim();
  } else {
    const ifSplit = splitTopOnce(head, ' if ');
    if (ifSplit) {
      head = ifSplit[0].trim();
      condBody = splitStatements([ifSplit[1].trim()]);
    }
  }
  if (head.startsWith(':=')) {
    return {
      name: prev.name, params: prev.params, body: condBody,
      returnExpr: head.slice(2).trim(),
    };
  }
  if (head === '') {
    return { name: prev.name, params: prev.params, body: condBody, returnExpr: prev.returnExpr };
  }
  return null;
}

// _lib definitions, parsed once and cached. Rules may depend on _lib
// helpers but never on another rule, so every rule is checked against
// _lib merged with its own file (local definitions shadow _lib ones;
// in practice no rule file redefines a _lib name).
let libContextCache: ScanContext | null = null;

export function loadLibContext(): ScanContext {
  if (libContextCache) return libContextCache;
  const helpers = new Map<string, Block[]>();
  const constExprs = new Map<string, string>();
  const libDir = path.join(HERE, '..', 'rules', '_lib');
  let files: string[] = [];
  try {
    files = fs.readdirSync(libDir).filter((f) => f.endsWith('.rego')).sort();
  } catch {
    files = [];
  }
  for (const f of files) {
    const parsed = parseRego(fs.readFileSync(path.join(libDir, f), 'utf8'));
    for (const b of parsed.blocks) {
      if (!helpers.has(b.name)) helpers.set(b.name, []);
      helpers.get(b.name)!.push(b);
    }
    for (const [name, expr] of parsed.constExprs) constExprs.set(name, expr);
  }
  const consts = evaluateConsts(constExprs, new Map());
  libContextCache = { helpers, consts, constExprs };
  return libContextCache;
}

/** Merge a rule file's definitions over the _lib context. */
export function mergeContext(lib: ScanContext, local: ParsedRego): ScanContext {
  const helpers = new Map(lib.helpers);
  const localNames = new Set<string>();
  for (const b of local.blocks) {
    if (b.name === 'violation') continue;
    if (!localNames.has(b.name)) {
      helpers.set(b.name, []);
      localNames.add(b.name);
    }
    helpers.get(b.name)!.push(b);
  }
  const constExprs = new Map(lib.constExprs);
  for (const [name, expr] of local.constExprs) constExprs.set(name, expr);
  const consts = evaluateConsts(constExprs, new Map());
  return { helpers, consts, constExprs };
}


// ------------------------------------------------------- substitution --------
function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Simultaneous identifier substitution outside string literals (both
 * "..." and raw `...`). Simultaneous matters: substituting a parameter
 * with a caller variable whose name is also a helper local being renamed
 * must not then rename the substituted occurrence (variable capture).
 */
function substOutsideStrings(line: string, mapping: Map<string, string>): string {
  if (mapping.size === 0) return line;
  const keys = [...mapping.keys()].sort((a, b) => b.length - a.length);
  const re = new RegExp(`\\b(${keys.map(escapeRegExp).join('|')})\\b`, 'g');
  const parts = line.split(/("(?:[^"\\]|\\.)*"|`[^`]*`)/);
  for (let idx = 0; idx < parts.length; idx++) {
    if (idx % 2 === 0) {
      parts[idx] = parts[idx].replace(re, (m) => mapping.get(m) ?? m);
    }
  }
  return parts.join('');
}

// --------------------------------------------------------- alternatives ------
// Alternative expansion: _lib/local helper clauses, comprehension and
// collection witnesses, finite-table branching, and negated presence
// helpers are expanded textually into alternative bodies before operand
// extraction. Every expansion is an exact existential unfolding or an
// over-approximation (a dropped guard/negation stays as an ignored line);
// alternatives are never truncated — an expansion that would exceed the
// cap is skipped instead, because slicing alternatives could drop the
// one satisfiable branch and manufacture a false DEAD.
const MAX_ALT = 32;
const MAX_BODY_LINES = 240;
const MAX_ROUNDS = 24;

// Guard helpers ("is this list countable / unconditional / unknown")
// are not expanded: their bodies are absence-of-marker checks whose
// modelled fragments (a count(...) == 0 over a comprehension) would
// manufacture SAT verdicts without modelling the rule's decisive
// condition. Leaving them as ignored lines is the conservative side.
const GUARD_HELPER_RE =
  /^_pf_(?:countable|unconditional|static_list|unknown|list_unknown|ll_|marker|raw_present)/;

function isGuardHelper(name: string): boolean {
  return GUARD_HELPER_RE.test(name)
    || /_(?:countable|unconditional)_/.test(name)
    || /_unknown$/.test(name);
}

// Value-read helpers the operand layer models directly by name (verified
// definition shapes; see Alternative.resolveOperand). Expanding them in
// expression position would only lose the shared operand key.
const OPERAND_HELPERS = new Set([
  '_pf_tonum', '_pf_onum', '_pf_oval', '_pf_lit', '_pf_num', '_pf_default',
  '_pf_s3lib_lit', '_pf_s3xlib_lit', '_pf_docdb_lit', '_pf_iotlib_lit',
  '_pf_nfwlib_lit', '_pf_waflib_lit', '_pf_ecs_cget',
  '_pf_batch_oget', '_pf_ecs_oget', '_pf_ekslib_oget', '_pf_elb_oget',
  '_pf_galib_oget', '_pf_bklib_get', '_pf_cplib_get', '_pf_ecrlib_get',
  '_pf_r53lib_get', '_pf_r53r_get', '_pf_r53z_get', '_pf_sd_get',
  '_pf_batch_get', '_pf_docdb_get', '_pf_ecs_get', '_pf_ekslib_get',
  '_pf_elb_get', '_pf_galib_get', '_pf_gluelib_get', '_pf_lam_get',
  '_pf_neptunelib_get', '_pf_rds_get', '_pf_redshiftlib_get', '_pf_rsslib_get',
]);

interface ExpandState {
  readonly helpers: Map<string, Block[]>;
  readonly consts: Map<string, ConstValue>;
  readonly constExprs: Map<string, string>;
  readonly setConsts: Map<string, Literal['v'][]>;
  readonly notes: string[];
  readonly noted: Set<string>;
  fresh: number;
  depth: number;
}

function freshVar(state: ExpandState, prefix = 'h'): string {
  state.fresh += 1;
  return `__pf_${prefix}${state.fresh}`;
}

function noteOnce(state: ExpandState, key: string, note: string): void {
  if (state.noted.has(key)) return;
  state.noted.add(key);
  state.notes.push(note);
}

/** Identifiers bound by a pattern text ([a, b], {k: v}, plain name). */
function patternVars(pattern: string): string[] {
  const out: string[] = [];
  for (const m of pattern.matchAll(/[A-Za-z_]\w*/g)) {
    const w = m[0];
    if (w !== '_' && !w.startsWith('_pf_') && !['true', 'false', 'null'].includes(w)) {
      out.push(w);
    }
  }
  return out;
}

/** Local variables bound inside clause body lines (for alpha-renaming). */
function collectLocals(lines: string[]): Set<string> {
  const locals = new Set<string>();
  for (const line of lines) {
    const bind = /^(\w+)\s*:=/.exec(line);
    if (bind && bind[1] !== '_') locals.add(bind[1]);
    for (const m of line.matchAll(/\b(?:some|every)\s+(.+?)\s+in\s+/g)) {
      for (const v of patternVars(m[1])) locals.add(v);
    }
  }
  return locals;
}

/** Lines binding a pattern to an expression (tuple/object destructuring). */
function destructureLines(patternRaw: string, expr: string, out: string[]): void {
  const pattern = patternRaw.trim();
  if (/^[A-Za-z_]\w*$/.test(pattern)) {
    out.push(`${pattern} := ${expr}`);
    return;
  }
  if (pattern.startsWith('[') && pattern.endsWith(']')) {
    const pats = splitTop(pattern.slice(1, -1));
    const elemItems = expr.startsWith('[') && expr.endsWith(']')
      && !isComprehensionInner(expr.slice(1, -1))
      ? splitTop(expr.slice(1, -1)) : null;
    pats.forEach((p, idx) => {
      destructureLines(p, elemItems && elemItems[idx] !== undefined
        ? elemItems[idx] : `${expr}[${idx}]`, out);
    });
    return;
  }
  if (pattern.startsWith('{') && pattern.endsWith('}')) {
    for (const part of splitTop(pattern.slice(1, -1))) {
      const kv = splitTopOnce(part, ':');
      if (kv) {
        const keyLit = parseLiteral(kv[0].trim());
        const key = keyLit && keyLit.t === 'str' ? keyLit.v : kv[0].trim();
        destructureLines(kv[1], `${expr}.${key}`, out);
      } else if (/^[A-Za-z_]\w*$/.test(part.trim())) {
        out.push(`${part.trim()} := ${expr}.${part.trim()}`);
      }
    }
    return;
  }
  // Literal pattern: an equality condition.
  out.push(`${expr} == ${pattern}`);
}

/**
 * Instantiate one helper clause with call arguments: parameters are
 * substituted, literal parameters become equality conditions (or make
 * the clause inapplicable), and helper locals are alpha-renamed to
 * fresh names so they cannot capture caller variables. Returns the
 * clause body lines plus the target binding, or null if inapplicable.
 */
function instantiateClause(
  state: ExpandState,
  clause: Block,
  args: string[],
  extra: { target?: string; elemPattern?: string; elemEq?: string } = {},
): string[] | null {
  if (args.length !== clause.params.length) return null;
  const mapping = new Map<string, string>();
  const preLines: string[] = [];
  for (let idx = 0; idx < clause.params.length; idx++) {
    const param = clause.params[idx].trim();
    const arg = args[idx].trim();
    if (param === '_') {
      continue;
    } else if (/^[A-Za-z_]\w*$/.test(param)) {
      mapping.set(param, arg);
    } else if (parseLiteral(param) !== null) {
      const argLit = parseLiteral(arg);
      if (argLit !== null) {
        if (!eqLiteral(argLit, parseLiteral(param))) return null;
      } else {
        preLines.push(`${arg} == ${param}`);
      }
    } else {
      destructureLines(param, arg, preLines);
    }
  }
  const paramNames = new Set(clause.params.flatMap((p) => patternVars(p)));
  const clauseLines = [...clause.body];
  if (clause.returnExpr) clauseLines.push(clause.returnExpr);
  if (clause.containsExpr) clauseLines.push(clause.containsExpr);
  for (const local of collectLocals(clauseLines)) {
    if (!mapping.has(local) && !paramNames.has(local)) {
      mapping.set(local, `${freshVar(state)}_${local}`);
    }
  }
  const subst = (text: string): string => {
    let out = substOutsideStrings(text, mapping);
    // Each remaining wildcard is a distinct variable in Rego.
    out = out.replace(/\b_\b/g, () => freshVar(state, 'w'));
    return out;
  };
  const lines = [...preLines, ...clause.body.map(subst)];
  if (extra.target !== undefined && clause.returnExpr !== undefined) {
    lines.push(`${extra.target} := ${subst(clause.returnExpr)}`);
  }
  if (clause.containsExpr !== undefined) {
    const elem = subst(clause.containsExpr);
    if (extra.elemPattern !== undefined) destructureLines(extra.elemPattern, elem, lines);
    if (extra.elemEq !== undefined) lines.push(`${elem} == ${extra.elemEq}`);
  }
  return lines;
}

/** Parse `[elem | body]` / `{elem | body}` comprehension text. */
function parseComprehension(
  expr: string,
): { elem: string; body: string[]; objectKey: string | null } | null {
  const e = expr.trim();
  if (!((e.startsWith('[') && e.endsWith(']')) || (e.startsWith('{') && e.endsWith('}')))) {
    return null;
  }
  if (scanParen(e, 0) !== e.length - 1) return null;
  const inner = e.slice(1, -1);
  if (!isComprehensionInner(inner)) return null;
  const pipe = splitTopOnce(inner, '|');
  if (!pipe) return null;
  let elem = pipe[0].trim();
  let objectKey: string | null = null;
  if (e.startsWith('{')) {
    const kv = splitTopOnce(elem, ':');
    if (kv && !/^\s*"(?:[^"\\]|\\.)*"\s*$/.test(kv[0])) {
      objectKey = kv[0].trim();
      elem = kv[1].trim();
    }
  }
  return { elem, body: splitTop(pipe[1], ';'), objectKey };
}

/** The binding expression of a variable earlier in the alternative, if any. */
function boundExprOf(alt: string[], ident: string): string | null {
  for (const line of alt) {
    const m = new RegExp(`^${escapeRegExp(ident)}\\s*:=\\s*(.+)$`).exec(line);
    if (m) return m[1].trim();
  }
  return null;
}

/** Stable identity text for a collection expression (nonempty linking). */
function collIdentity(state: ExpandState, alt: string[], collRaw: string, depth = 0): string {
  const coll = collRaw.trim().replace(/\s+/g, ' ');
  if (depth < 4 && /^[A-Za-z_]\w*$/.test(coll)) {
    const bound = boundExprOf(alt, coll);
    if (bound !== null && bound !== coll) return collIdentity(state, alt, bound, depth + 1);
  }
  return coll;
}

function nonemptyLine(identity: string, isNonempty: boolean): string {
  return `__pf_nonempty(${JSON.stringify(identity)}) == ${isNonempty ? 'true' : 'false'}`;
}

/**
 * Witness lines for one element of a collection: the existential
 * unfolding of `some pattern in coll` / `expr in coll`. Returns a list
 * of alternatives (each a list of lines), or null when the collection
 * form is left to the operand layer (flatten_list, object.get lists,
 * resolve lists, split results) or cannot be unfolded exactly.
 */
function collectionWitness(
  state: ExpandState,
  alt: string[],
  collRaw: string,
  target: { pattern?: string; keyVar?: string; eq?: string },
  depth = 0,
): string[][] | null {
  if (depth > 6) return null;
  let coll = collRaw.trim();
  if (coll.startsWith('(') && coll.endsWith(')') && scanParen(coll, 0) === coll.length - 1) {
    coll = coll.slice(1, -1).trim();
  }
  const bindTarget = (elemExpr: string, lines: string[]): void => {
    if (target.pattern !== undefined) destructureLines(target.pattern, elemExpr, lines);
    if (target.eq !== undefined) lines.push(`${elemExpr} == ${target.eq}`);
  };
  // Evaluated constants: finite sets/arrays/objects, resource sets.
  const constVal = parseConstExpr(coll, state.consts);
  if (constVal !== null) {
    if (constVal.t === 'set' || constVal.t === 'array') {
      if (constVal.items.length === 0 || constVal.items.length > MAX_ALT) return null;
      return constVal.items.map((item) => {
        const lines: string[] = [];
        bindTarget(constToExpr(item), lines);
        return lines;
      });
    }
    if (constVal.t === 'object') {
      if (constVal.entries.length === 0 || constVal.entries.length > MAX_ALT) return null;
      return constVal.entries.map(([k, v]) => {
        const lines: string[] = [];
        if (target.keyVar) lines.push(`${target.keyVar} := ${JSON.stringify(k)}`);
        bindTarget(constToExpr(v), lines);
        return lines;
      });
    }
    if (constVal.t === 'resources' && target.pattern !== undefined
      && /^[A-Za-z_]\w*$/.test(target.pattern)) {
      return [[`${target.pattern} in resources_of_type(${JSON.stringify(constVal.rtype)})`]];
    }
    if (constVal.t === 'resources' && target.eq !== undefined) {
      return [[`${target.eq} in resources_of_type(${JSON.stringify(constVal.rtype)})`]];
    }
    return null;
  }
  // Comprehension: body conditions plus the element binding.
  const comp = parseComprehension(coll);
  if (comp) {
    const mapping = new Map<string, string>();
    for (const local of collectLocals([...comp.body, comp.elem])) {
      mapping.set(local, `${freshVar(state)}_${local}`);
    }
    const subst = (text: string): string => substOutsideStrings(text, mapping);
    const lines = comp.body.map(subst);
    if (target.keyVar && comp.objectKey !== null) {
      lines.push(`${target.keyVar} := ${subst(comp.objectKey)}`);
    }
    bindTarget(subst(comp.elem), lines);
    return [lines];
  }
  // Union / array.concat: one alternative per side.
  const unionParts = splitTop(coll, '|');
  if (unionParts.length > 1) {
    const out: string[][] = [];
    for (const part of unionParts) {
      const w = collectionWitness(state, alt, part, target, depth + 1);
      if (w === null) return null;
      out.push(...w);
      if (out.length > MAX_ALT) return null;
    }
    return out;
  }
  const arrayConcat = parseCallArgs(coll, 'array.concat');
  if (arrayConcat && arrayConcat.length === 2) {
    const out: string[][] = [];
    for (const part of arrayConcat) {
      const w = collectionWitness(state, alt, part, target, depth + 1);
      if (w === null) return null;
      out.push(...w);
      if (out.length > MAX_ALT) return null;
    }
    return out;
  }
  // numbers.range(lo, hi): an integer between the bounds.
  const range = parseCallArgs(coll, 'numbers.range');
  if (range && range.length === 2 && target.pattern !== undefined
    && /^[A-Za-z_]\w*$/.test(target.pattern)) {
    return [[`${target.pattern} >= ${range[0]}`, `${target.pattern} <= ${range[1]}`]];
  }
  // Helper call returning a collection, or a partial-set/constant name.
  const callM = /^(_pf_\w+)\((.*)\)$/.exec(coll);
  if (callM && scanParen(coll, callM[1].length) === coll.length - 1) {
    const name = callM[1];
    if (isGuardHelper(name) || OPERAND_HELPERS.has(name)) return null;
    const clauses = state.helpers.get(name);
    if (!clauses) return null;
    const args = callM[2].trim() === '' ? [] : splitTop(callM[2]);
    const out: string[][] = [];
    for (const clause of clauses) {
      if (clause.returnExpr === undefined) continue;
      const fresh = freshVar(state, 'c');
      const lines = instantiateClause(state, clause, args, { target: fresh });
      if (lines === null) continue;
      if (target.pattern !== undefined) {
        const someLine = target.keyVar
          ? `some ${target.keyVar}, ${target.pattern} in ${fresh}`
          : `some ${target.pattern} in ${fresh}`;
        lines.push(someLine);
      } else if (target.eq !== undefined) {
        lines.push(`${target.eq} in ${fresh}`);
      }
      out.push(lines);
    }
    return out.length ? out : null;
  }
  if (/^_pf_\w+$/.test(coll)) {
    const clauses = state.helpers.get(coll);
    if (clauses && clauses.some((c) => c.containsExpr !== undefined)) {
      const out: string[][] = [];
      for (const clause of clauses) {
        if (clause.containsExpr === undefined) continue;
        const lines = instantiateClause(state, clause, [], {
          elemPattern: target.pattern,
          elemEq: target.eq,
        });
        if (lines !== null) out.push(lines);
      }
      return out.length ? out : null;
    }
    const constExpr = state.constExprs.get(coll);
    if (constExpr !== undefined) {
      return collectionWitness(state, alt, constExpr, target, depth + 1);
    }
    return null;
  }
  // Variable bound to a collection expression earlier in the alternative.
  if (/^[A-Za-z_]\w*$/.test(coll)) {
    const bound = boundExprOf(alt, coll);
    if (bound !== null && bound !== coll) {
      return collectionWitness(state, alt, bound, target, depth + 1);
    }
  }
  return null;
}

/** Parse `some [k, ]pattern in coll`. */
function parseSomeLine(
  line: string,
): { keyVar?: string; pattern: string; coll: string } | null {
  if (!line.startsWith('some ')) return null;
  const rest = line.slice('some '.length);
  const split = splitTopOnce(rest, ' in ');
  if (!split) return null;
  const patternPart = split[0].trim();
  const coll = split[1].trim();
  const parts = splitTop(patternPart);
  if (parts.length === 2 && !patternPart.startsWith('[') && !patternPart.startsWith('{')) {
    return { keyVar: parts[0].trim(), pattern: parts[1].trim(), coll };
  }
  return { pattern: patternPart, coll };
}

/** Find the first expandable helper call inside an expression line. */
function findHelperCall(
  state: ExpandState,
  line: string,
): { name: string; args: string[]; start: number; end: number } | null {
  const re = /(_pf_\w+)\(/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line)) !== null) {
    // Skip matches inside string literals: the synthetic
    // __pf_nonempty("_pf_items(name)") line carries a helper call as
    // identity text, and expanding it there both corrupts the identity
    // and loops (each expansion mints a fresh identity).
    let inStr = false;
    let inRaw = false;
    for (let i = 0; i < m.index; i++) {
      const c = line[i];
      if (inStr) {
        if (c === '\\') i += 1;
        else if (c === '"') inStr = false;
      } else if (inRaw) {
        if (c === '`') inRaw = false;
      } else if (c === '"') inStr = true;
      else if (c === '`') inRaw = true;
    }
    if (inStr || inRaw) continue;
    const name = m[1];
    if (isGuardHelper(name) || OPERAND_HELPERS.has(name)) continue;
    const clauses = state.helpers.get(name);
    if (!clauses || !clauses.some((c) => c.returnExpr !== undefined)) continue;
    const openIdx = m.index + name.length;
    const close = scanParen(line, openIdx);
    if (close < 0) continue;
    const inner = line.slice(openIdx + 1, close).trim();
    return {
      name,
      args: inner === '' ? [] : splitTop(inner),
      start: m.index,
      end: close + 1,
    };
  }
  return null;
}

/**
 * Extract the failure options of an expanded helper clause body: the
 * clause fails iff at least one of its atoms fails, so the negation is
 * the disjunction over flipped atoms. Only atoms whose operands are
 * defined whenever the helper is called may be flipped — Rego failure
 * also covers undefined operands, and a flipped comparison that
 * requires the operand to exist would miss that failure mode and
 * could manufacture a false DEAD. Split-element atoms therefore also
 * contribute a count <= index option (the undefined case), bindings
 * that may be undefined reject the clause, and anything unrecognised
 * rejects it too (the negated helper stays unmodelled).
 */
function clauseFailureOptions(
  body: string[],
): { keepLines: string[]; options: string[] } | null {
  const keepLines: string[] = [];
  const options: string[] = [];
  const sentinelBindings = new Map<string, { obj: string; key: string }>();
  const guards: string[] = [];
  const enumerated = new Set<string>();
  const presenceObjs: string[] = [];
  let hasAbsenceAtom = false;
  const flipOp: Record<string, string> = {
    '==': '!=', '!=': '==', '<': '>=', '<=': '>', '>': '<=', '>=': '<',
  };
  const sentinelRe = new RegExp(
    `^object\\.get\\((.+),\\s*(.+),\\s*"${ABSENT}"\\)\\s*(==|!=)\\s*"${ABSENT}"$`,
  );
  // Sentinel key may be a variable bound to a literal earlier in the
  // clause (some k in keys; not absent(name, k)) or the last element
  // of a literal path array (absent_at(name, ["A", "B"])).
  const resolveSentinelKey = (keyText: string): string | null => {
    const t = keyText.trim();
    const lit = parseLiteral(t);
    if (lit && lit.t === 'str') return lit.v;
    if (/^[A-Za-z_]\w*$/.test(t)) {
      for (const line of body) {
        const bm = new RegExp(`^${t}\\s*:=\\s*("(?:[^"\\\\]|\\\\.)*")$`).exec(line);
        if (bm) {
          const v = parseLiteral(bm[1]);
          if (v && v.t === 'str') return v.v;
        }
      }
      return null;
    }
    if (t.startsWith('[')) {
      const close = scanParen(t, 0);
      if (close > 0 && /^\[count\(/.test(t.slice(close + 1))) {
        const parts = splitTop(t.slice(1, close));
        const v = parseLiteral(parts[parts.length - 1].trim());
        if (v && v.t === 'str') return v.v;
      }
    }
    return null;
  };
  const getBindRe = new RegExp(
    `^(\\w+)\\s*:=\\s*object\\.get\\((.+),\\s*"([^"]+)",\\s*"${ABSENT}"\\)$`,
  );
  const definedSide = (side: string): boolean => {
    const t = side.trim();
    return /^[A-Za-z_]\w*$/.test(t) || parseLiteral(t) !== null
      || /^count\(\w+\)$/.test(t);
  };
  for (const line of body) {
    let m = sentinelRe.exec(line);
    if (line.startsWith('object.get(')) {
      // Parse with call-args splitting: a greedy regex splits at commas
      // inside an array-literal key (absent_at path argument).
      const close = scanParen(line, 'object.get'.length);
      const args = close > 0 ? parseCallArgs(line.slice(0, close + 1), 'object.get') : null;
      const rest = close > 0 ? line.slice(close + 1).trim() : '';
      const cmpM = new RegExp(`^(==|!=)\\s*"${ABSENT}"$`).exec(rest);
      if (args && args.length === 3 && cmpM
        && args[2].trim() === `"${ABSENT}"`) {
        const key = resolveSentinelKey(args[1]);
        if (key === null) return null;
        presenceObjs.push(args[0].trim());
        if (cmpM[1] === '==') hasAbsenceAtom = true;
        const flipped = cmpM[1] === '!=' ? '==' : '!=';
        options.push(
          `object.get(${args[0].trim()}, ${JSON.stringify(key)}, "${ABSENT}") ${flipped} "${ABSENT}"`,
        );
        continue;
      }
      m = null;
    }
    m = getBindRe.exec(line);
    if (m) {
      sentinelBindings.set(m[1], { obj: m[2].trim(), key: m[3] });
      continue;
    }
    m = /^(\w+)\s*(==|!=)\s*"__pf_absent"$/.exec(line);
    if (m && sentinelBindings.has(m[1])) {
      const b = sentinelBindings.get(m[1])!;
      presenceObjs.push(b.obj);
      if (m[2] === '==') hasAbsenceAtom = true;
      const flipped = m[2] === '!=' ? '==' : '!=';
      options.push(
        `object.get(${b.obj}, ${JSON.stringify(b.key)}, "${ABSENT}") ${flipped} "${ABSENT}"`,
      );
      continue;
    }
    // Bare getter call: defined exactly when the field is present.
    const getCallM = /^(_pf_\w+)\(/.exec(line);
    if (getCallM && (OGET_HELPERS.has(getCallM[1]) || RGET_HELPERS.has(getCallM[1])
      || getCallM[1] === '_pf_ecs_cget')) {
      const args = parseCallArgs(line, getCallM[1]);
      const keyLit = args && args.length === 2 ? parseLiteral(args[1].trim()) : null;
      if (!args || !keyLit || keyLit.t !== 'str') return null;
      const obj = RGET_HELPERS.has(getCallM[1])
        ? `input.resources[${args[0].trim()}].properties`
        : getCallM[1] === '_pf_ecs_cget'
          ? `${args[0].trim()}.value`
          : args[0].trim();
      presenceObjs.push(obj);
      options.push(
        `object.get(${obj}, ${JSON.stringify(keyLit.v)}, "${ABSENT}") == "${ABSENT}"`,
      );
      continue;
    }
    m = /^is_object\((.+)\)$/.exec(line);
    if (m) {
      guards.push(m[1].trim());
      continue;
    }
    m = /^some\s+(\w+)\s+in\s+resources_of_type\(/.exec(line);
    if (m) {
      enumerated.add(m[1]);
      keepLines.push(line);
      continue;
    }
    m = /^__pf_nonempty\(("(?:[^"\\]|\\.)*")\) == (true|false)$/.exec(line);
    if (m) {
      options.push(`__pf_nonempty(${m[1]}) == ${m[2] === 'true' ? 'false' : 'true'}`);
      continue;
    }
    // String predicates / regex on a defined operand.
    m = /^(contains|startswith|endswith)\(\s*(\w+)\s*,\s*("(?:[^"\\]|\\.)*")\s*\)$/.exec(line);
    if (m) {
      options.push(`not ${line}`);
      continue;
    }
    m = /^(contains|startswith|endswith)\(\s*(\w+)\[(\d+)\]\s*,\s*("(?:[^"\\]|\\.)*")\s*\)$/.exec(line);
    if (m) {
      options.push(`not ${line}`);
      options.push(`count(${m[2]}) <= ${m[3]}`);
      continue;
    }
    if (/^regex\.match\(/.test(line)) {
      const args = parseCallArgs(line, 'regex.match');
      if (args && args.length === 2 && /^[A-Za-z_]\w*$/.test(args[1].trim())) {
        options.push(`not ${line}`);
        continue;
      }
      return null;
    }
    // Type guard on a defined operand: the flipped form is ignored by
    // extraction, which only weakens that branch (sound both ways).
    m = /^is_(string|number|boolean|array|object)\(\s*(\w+)\s*\)$/.exec(line);
    if (m) {
      options.push(`not ${line}`);
      continue;
    }
    // Membership of a defined operand in a finite set.
    m = /^(\w+)\s+in\s+(\{.+\}|_pf_\w+)$/.exec(line);
    if (m) {
      options.push(`not ${line}`);
      continue;
    }
    // Atomic comparison between defined sides, or a split element
    // (whose undefined case is the count option).
    const cmpM = /^(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$/.exec(line);
    if (cmpM && !line.includes(':=') && !line.startsWith('not ')) {
      const [, lo, op, ro] = cmpM;
      const elemM = /^(\w+)\[(\d+)\]$/.exec(lo.trim())
        ?? /^(\w+)\[(\d+)\]$/.exec(ro.trim());
      if (elemM && (definedSide(lo) || definedSide(ro))) {
        options.push(`${lo.trim()} ${flipOp[op]} ${ro.trim()}`);
        options.push(`count(${elemM[1]}) <= ${elemM[2]}`);
        continue;
      }
      if (definedSide(lo) && definedSide(ro)) {
        options.push(`${lo.trim()} ${flipOp[op]} ${ro.trim()}`);
        continue;
      }
      return null;
    }
    // Bindings that are always defined when their inputs are.
    m = /^(\w+)\s*:=\s*(.+)$/.exec(line);
    if (m && m[1] !== '_') {
      const rhs = m[2].trim();
      const safe = /^(split|count|round|abs|min|max|concat|sprintf|lower|upper|trim_space|trim_prefix|trim_suffix|substring|replace|object\.get|array\.concat|json\.unmarshal)\(/.test(rhs)
        || /^[A-Za-z_]\w*$/.test(rhs)
        || parseLiteral(rhs) !== null
        || /^[\w\s+\-*/%().]+$/.test(rhs)
        || /^input\.resources\[.+\]\.properties$/.test(rhs)
        || rhs.startsWith('[') || rhs.startsWith('{');
      if (!safe) return null;
      keepLines.push(line);
      continue;
    }
    if (/^_\s*:=/.test(line)) continue;
    return null;
  }
  if (options.length === 0) return null;
  // is_object guards on a presence atom's object are subsumed by the
  // flipped sentinel (absent object => sentinel absent); a guard on
  // anything else is an extra failure mode we do not model.
  const aliasPairs: [string, string][] = [];
  const rhsByIdent = new Map<string, string>();
  for (const line of keepLines) {
    const m = /^(\w+)\s*:=\s*(.+)$/.exec(line);
    if (m) {
      rhsByIdent.set(m[1], m[2].trim());
      if (/^\w+$/.test(m[2].trim())) aliasPairs.push([m[1], m[2].trim()]);
    }
  }
  for (const [a, ra] of rhsByIdent) {
    for (const [b, rb] of rhsByIdent) {
      if (a !== b && ra === rb) aliasPairs.push([a, b]);
    }
  }
  const aliasEquiv = (a: string, b: string): boolean => {
    const seen = new Set<string>([a]);
    const queue = [a];
    while (queue.length) {
      const cur = queue.pop()!;
      if (cur === b) return true;
      for (const [x, y] of aliasPairs) {
        const nxt = x === cur ? y : y === cur ? x : null;
        if (nxt !== null && !seen.has(nxt)) { seen.add(nxt); queue.push(nxt); }
      }
    }
    return false;
  };
  if (hasAbsenceAtom) {
    // not-absent does not cover the guard failing (props absent makes
    // the sentinel absent, so the absence clause succeeds only via
    // the guard): the guard's negation is a real failure option. Its
    // flipped form is ignored by extraction, weakening only that
    // branch. For presence atoms the flipped sentinel already covers
    // guard failure, so the guard is dropped there.
    for (const g of guards) options.push(`not is_object(${g})`);
  } else if (guards.some((g) => !presenceObjs.some((o) => aliasEquiv(g, o)))) {
    return null;
  }
  for (const v of enumerated) {
    const re = new RegExp(`\\b${escapeRegExp(v)}\\b`);
    if (options.some((o) => re.test(o))) return null;
  }
  return { keepLines, options };
}

/**
 * Expand `not helper(args)` when every clause is a conjunction of
 * defined-operand atoms (presence/absence, atomic comparisons, string
 * predicates, finite membership): the negation is, per clause, the
 * disjunction of flipped atoms, combined across clauses as a cartesian
 * product of alternatives. Returns replacement alternatives, or null
 * to leave the line unmodelled. Coverage-style helpers (existential
 * scans over resources) do not have this shape and stay unmodelled.
 */
function negatedHelperLines(
  state: ExpandState,
  name: string,
  argsRaw: string[],
  outerAlt: string[] = [],
): string[][] | null {
  // An argument variable bound to a literal in the outer alternative
  // (some k in keys; not absent(name, k)) is substituted by that
  // literal, so sentinel keys resolve inside the clause.
  const args = argsRaw.map((a) => {
    const t = a.trim();
    if (!/^[A-Za-z_]\w*$/.test(t)) return a;
    for (const line of outerAlt) {
      const bm = new RegExp(`^${t}\\s*:=\\s*(.+)$`).exec(line);
      if (bm && parseLiteral(bm[1].trim()) !== null) return bm[1].trim();
    }
    return a;
  });
  if (state.depth >= 4) return null;
  const clauses = state.helpers.get(name);
  if (!clauses || clauses.length === 0) return null;
  const perClause: { keepLines: string[]; options: string[] }[] = [];
  for (const clause of clauses) {
    if (clause.returnExpr !== undefined || clause.containsExpr !== undefined) return null;
    const inst = instantiateClause(state, clause, args);
    if (inst === null) continue; // clause inapplicable for these arguments
    state.depth += 1;
    const sub = expandAlternativesInner(inst, state);
    state.depth -= 1;
    for (const alt of sub) {
      const failure = clauseFailureOptions(alt);
      if (failure === null) return null;
      perClause.push(failure);
    }
  }
  if (perClause.length === 0) return null;
  let combos: string[][] = [[]];
  for (const { keepLines, options } of perClause) {
    const next: string[][] = [];
    for (const combo of combos) {
      for (const option of options) {
        next.push([...combo, ...keepLines, option]);
        if (next.length > MAX_ALT) return null;
      }
    }
    combos = next;
  }
  return combos;
}

/**
 * Find the first expandable line in an alternative and return the
 * replacement alternatives for the whole body, or null. Expansions
 * producing more than maxNew alternatives are skipped (never sliced).
 */
function findExpansion(
  state: ExpandState,
  alt: string[],
  maxNew: number,
): string[][] | null {
  const splice = (idx: number, replacementAlts: string[][]): string[][] =>
    replacementAlts.map((rep) => [...alt.slice(0, idx), ...rep, ...alt.slice(idx + 1)]);
  const acceptable = (alts: string[][]): boolean =>
    alts.length >= 1 && alts.length <= maxNew
    && alts.every((a) => a.length <= MAX_BODY_LINES);

  for (let idx = 0; idx < alt.length; idx++) {
    const line = alt[idx];

    // some pattern in collection
    const some = parseSomeLine(line);
    if (some) {
      const witness = collectionWitness(state, alt, some.coll, {
        pattern: some.pattern,
        keyVar: some.keyVar,
      });
      if (witness !== null) {
        const identity = collIdentity(state, alt, some.coll);
        const alts = splice(idx, witness.map((w) => [nonemptyLine(identity, true), ...w]));
        if (acceptable(alts)) return alts;
        noteOnce(state, `cap:${line}`,
          `expansion skipped (alternative cap): ${line.slice(0, 120)}`);
        continue;
      }
      continue;
    }

    // every pattern in finite collection { cond }: conjunction over elements
    const everyM = /^every\s+(.+?)\s+in\s+(.+?)\s*\{(.*)\}$/.exec(line);
    if (everyM) {
      const collVal = parseConstExpr(everyM[2].trim(), state.consts);
      if (collVal !== null && (collVal.t === 'set' || collVal.t === 'array')
        && collVal.items.length >= 1 && collVal.items.length <= 16) {
        const conds = splitTop(everyM[3], ';');
        const lines: string[] = [];
        for (const item of collVal.items) {
          const mapping = new Map<string, string>();
          const pattern = everyM[1].trim();
          if (/^[A-Za-z_]\w*$/.test(pattern)) {
            mapping.set(pattern, constToExpr(item));
            for (const cond of conds) lines.push(substOutsideStrings(cond, mapping));
          } else {
            const fresh = freshVar(state, 'e');
            destructureLines(pattern, fresh, lines);
            lines.unshift(`${fresh} := ${constToExpr(item)}`);
            lines.push(...conds);
          }
        }
        const alts = splice(idx, [lines]);
        if (acceptable(alts)) return alts;
      }
      continue;
    }

    // negated helper call
    const negM = /^not\s+(_pf_\w+)(?:\((.*)\))?$/.exec(line);
    if (negM && state.helpers.has(negM[1])) {
      if (state.noted.has(`neg:${line}`)) continue;
      const args = negM[2] === undefined || negM[2].trim() === ''
        ? [] : splitTop(negM[2]);
      const replacements = isGuardHelper(negM[1])
        ? null : negatedHelperLines(state, negM[1], args, alt);
      if (replacements !== null) {
        const alts = splice(idx, replacements);
        if (acceptable(alts)) {
          noteOnce(state, `negok:${negM[1]}`,
            `negated helper ${negM[1]}: modelled as flipped defined-operand atoms`);
          return alts;
        }
      }
      noteOnce(state, `neg:${line}`,
        `negated helper ${negM[1]}: NOT modelled (not a conjunction of defined-operand atoms)`);
      continue;
    }

    // binding: ident := rhs
    const bindM = /^(\w+)\s*:=\s*(.+)$/.exec(line);
    if (bindM) {
      const ident = bindM[1];
      const rhs = bindM[2].trim();
      // whole-RHS helper call
      const callM = /^(_pf_\w+)\((.*)\)$/.exec(rhs);
      if (callM && scanParen(rhs, callM[1].length) === rhs.length - 1
        && !isGuardHelper(callM[1]) && !OPERAND_HELPERS.has(callM[1])) {
        const clauses = state.helpers.get(callM[1]);
        if (clauses && clauses.some((c) => c.returnExpr !== undefined)) {
          const args = callM[2].trim() === '' ? [] : splitTop(callM[2]);
          const out: string[][] = [];
          for (const clause of clauses) {
            if (clause.returnExpr === undefined) continue;
            const lines = instantiateClause(state, clause, args, { target: ident });
            if (lines !== null) out.push(lines);
          }
          if (out.length) {
            const alts = splice(idx, out);
            if (acceptable(alts)) return alts;
            noteOnce(state, `cap:${line}`,
              `expansion skipped (alternative cap): ${line.slice(0, 120)}`);
            continue;
          }
        }
      }
      // finite-table index with a non-literal key: branch over entries
      const tableM = /^(_pf_\w+)\[\s*(.+?)\s*\]$/.exec(rhs);
      if (tableM && parseLiteral(tableM[2]) === null) {
        const table = state.consts.get(tableM[1]);
        if (table && table.t === 'object' && table.entries.length >= 1
          && table.entries.length <= MAX_ALT) {
          const out = table.entries.map(([k, v]) => [
            `${tableM[2]} == ${JSON.stringify(k)}`,
            `${ident} := ${constToExpr(v)}`,
          ]);
          const alts = splice(idx, out);
          if (acceptable(alts)) return alts;
          noteOnce(state, `cap:${line}`,
            `expansion skipped (alternative cap): ${line.slice(0, 120)}`);
          continue;
        }
      }
      // collection element: ident := coll[N] / coll[count(coll) - 1]
      const ti = parseTrailingIndex(rhs);
      const lastM = /^(.+)\[count\(\s*(.+?)\s*\)\s*-\s*1\]$/.exec(rhs);
      const collExpr = ti ? ti.arr : lastM && lastM[1].trim() === lastM[2].trim()
        ? lastM[1].trim() : null;
      if (collExpr !== null) {
        const witness = collectionWitness(state, alt, collExpr, { pattern: ident });
        if (witness !== null) {
          const alts = splice(idx, witness);
          if (acceptable(alts)) return alts;
          continue;
        }
      }
      // constant expression reference: expose the definition
      if (/^_pf_\w+$/.test(rhs) && !state.consts.has(rhs)
        && state.constExprs.has(rhs)) {
        const alts = splice(idx, [[`${ident} := ${state.constExprs.get(rhs)!}`]]);
        if (acceptable(alts)) return alts;
        continue;
      }
      // helper call nested inside the RHS expression
      const nested = findHelperCall(state, rhs);
      if (nested) {
        const fresh = freshVar(state, 'v');
        const callText = rhs.slice(nested.start, nested.end);
        const newRhs = rhs.slice(0, nested.start) + fresh + rhs.slice(nested.end);
        const alts = splice(idx, [[`${fresh} := ${callText}`, `${ident} := ${newRhs}`]]);
        if (acceptable(alts)) return alts;
      }
      continue;
    }

    // positive helper call as a whole line (predicate, or function
    // definedness check), or a zero-argument helper name
    const posM = /^(_pf_\w+)(?:\((.*)\))?$/.exec(line);
    if (posM && state.helpers.has(posM[1]) && !isGuardHelper(posM[1])) {
      const clauses = state.helpers.get(posM[1])!;
      const args = posM[2] === undefined || posM[2].trim() === ''
        ? [] : splitTop(posM[2]);
      const out: string[][] = [];
      for (const clause of clauses) {
        if (clause.containsExpr !== undefined) {
          const fresh = freshVar(state, 'e');
          const lines = instantiateClause(state, clause, args, { elemPattern: fresh });
          if (lines !== null) out.push(lines);
        } else if (clause.returnExpr !== undefined) {
          const lines = instantiateClause(state, clause, args, { target: '_' });
          if (lines !== null) out.push(lines);
        } else {
          const lines = instantiateClause(state, clause, args);
          if (lines !== null) out.push(lines);
        }
      }
      if (out.length) {
        const alts = splice(idx, out);
        if (acceptable(alts)) return alts;
        noteOnce(state, `cap:${line}`,
          `expansion skipped (alternative cap): ${line.slice(0, 120)}`);
        continue;
      }
      continue;
    }

    // count(collection) comparison
    const countM = /^count\(/.exec(line);
    if (countM) {
      const close = scanParen(line, 'count'.length);
      const rest = close >= 0 ? line.slice(close + 1).trim() : '';
      const cmpM = /^(==|!=|<=|>=|<|>)\s*(-?\d+)$/.exec(rest);
      if (cmpM) {
        const coll = line.slice('count('.length, close).trim();
        const op = cmpM[1];
        const num = parseInt(cmpM[2], 10);
        const identity = collIdentity(state, alt, coll);
        const wantsWitness = (op === '>' && num >= 0) || (op === '>=' && num >= 1)
          || (op === '!=' && num === 0) || (op === '==' && num >= 1);
        const wantsEmpty = (op === '==' && num === 0) || (op === '<' && num <= 1)
          || (op === '<=' && num <= 0);
        // Already unfolded with the same polarity: the count line itself
        // stays for extraction. The opposite polarity must still be
        // added — iteration (nonempty) plus count == 0 (empty) is
        // exactly the contradiction the linking exists to detect.
        if ((wantsEmpty && alt.includes(nonemptyLine(identity, false)))
          || (wantsWitness && alt.includes(nonemptyLine(identity, true)))) {
          continue;
        }
        if (wantsEmpty) {
          const alts = splice(idx, [[nonemptyLine(identity, false), line]]);
          if (acceptable(alts)) return alts;
          continue;
        }
        if (wantsWitness) {
          const fresh = freshVar(state, 'e');
          const witness = collectionWitness(state, alt, coll, { pattern: fresh });
          if (witness !== null) {
            const alts = splice(idx,
              witness.map((w) => [nonemptyLine(identity, true), ...w, line]));
            if (acceptable(alts)) return alts;
            continue;
          }
        }
      }
    }

    // membership: expr in collection (positive only)
    if (!line.startsWith('not ') && !line.startsWith('every ')) {
      const memSplit = splitTopOnce(line, ' in ');
      if (memSplit) {
        const lhs = memSplit[0].trim();
        const coll = memSplit[1].trim();
        const isFinite = parseConstExpr(coll, state.consts) !== null
          || coll.startsWith('{') || coll.startsWith('[')
          || /^resources_of_type\(/.test(coll)
          || /^object\.keys\(/.test(coll);
        if (!isFinite && !/^(?:some|every)\b/.test(lhs)) {
          const witness = collectionWitness(state, alt, coll, { eq: lhs });
          if (witness !== null) {
            const identity = collIdentity(state, alt, coll);
            const alts = splice(idx,
              witness.map((w) => [nonemptyLine(identity, true), ...w]));
            if (acceptable(alts)) return alts;
            noteOnce(state, `cap:${line}`,
              `expansion skipped (alternative cap): ${line.slice(0, 120)}`);
            continue;
          }
        }
      }
    }

    // helper call nested inside any other expression line
    const nested = findHelperCall(state, line);
    if (nested) {
      const fresh = freshVar(state, 'v');
      const callText = line.slice(nested.start, nested.end);
      const newLine = line.slice(0, nested.start) + fresh + line.slice(nested.end);
      const alts = splice(idx, [[`${fresh} := ${callText}`, newLine]]);
      if (acceptable(alts)) return alts;
    }
  }
  return null;
}

function expandAlternativesInner(body: string[], state: ExpandState): string[][] {
  let alts: string[][] = [[...body]];
  for (let round = 0; round < MAX_ROUNDS; round++) {
    let changed = false;
    const newAlts: string[][] = [];
    for (const alt of alts) {
      const maxNew = MAX_ALT - (alts.length - 1);
      const expanded = maxNew >= 1 ? findExpansion(state, alt, maxNew) : null;
      if (expanded !== null) {
        newAlts.push(...expanded);
        changed = true;
      } else {
        newAlts.push(alt);
      }
    }
    alts = newAlts;
    if (!changed) break;
    if (round === MAX_ROUNDS - 1) {
      noteOnce(state, 'rounds', `alternative expansion stopped after ${MAX_ROUNDS} rounds`);
    }
  }
  return alts;
}

/**
 * Expand helper calls, collection witnesses and finite-table branches
 * into alternative bodies. `helpers`/`setConsts` are the rule file's own
 * definitions (crossrule-scan); when `ctx` is given it carries the
 * merged _lib + local definitions and constants.
 */
export function expandAlternatives(
  body: string[],
  helpers: Map<string, Block[]>,
  setConsts: Map<string, Literal['v'][]>,
  ctx?: ScanContext,
): { alts: string[][]; notes: string[] } {
  const consts = ctx ? ctx.consts : new Map<string, ConstValue>();
  if (!ctx) {
    for (const [name, vals] of setConsts) {
      consts.set(name, {
        t: 'set',
        items: vals.map((v) => ({ t: 'scalar' as const, v })),
      });
    }
  }
  const state: ExpandState = {
    helpers: ctx ? ctx.helpers : helpers,
    consts,
    constExprs: ctx ? ctx.constExprs : new Map(),
    setConsts,
    notes: [],
    noted: new Set(),
    fresh: 0,
    depth: 0,
  };
  const alts = expandAlternativesInner(body, state);
  return { alts, notes: state.notes };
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

// Operand descriptors. 'value' is a template value read at a property
// path (resolve/object.get/field access), keyed `obj|Path` or a full
// element path; 'defaulted' is object.get with a non-sentinel default
// (present value or default, encoded as a disjunction so absence is
// never contradicted by a comparison the default satisfies); 'object'
// is an object identity for field reads; 'coll' a collection identity
// for count/nonempty linking; the rest are string transformations.
export type Operand =
  | { readonly kind: 'lit'; readonly lit: Literal }
  | { readonly kind: 'value' | 'num' | 'free' | 'coll' | 'object'; readonly key: string }
  | { readonly kind: 'defaulted'; readonly key: string; readonly dflt: Literal | null }
  | { readonly kind: 'splitcoll'; readonly defId: string }
  | { readonly kind: 'split'; readonly defId: string; readonly index: number }
  | { readonly kind: 'lower' | 'upper'; readonly source: Operand }
  | { readonly kind: 'strcat'; readonly parts: Operand[] }
  | { readonly kind: 'trim'; readonly fn: 'prefix' | 'suffix' | 'space'; readonly arg: string; readonly source: Operand }
  | { readonly kind: 'substr'; readonly source: Operand; readonly start: number; readonly len: number }
  | { readonly kind: 'replace'; readonly source: Operand; readonly from: string; readonly to: string };

/** A split(source, sep) decomposition, registered per alternative. */
interface SplitDef {
  readonly source: Operand;
  readonly sep: string;
}

export type Constraint =
  | { readonly type: 'present'; readonly key: string; readonly isPresent: boolean; readonly weak?: boolean }
  | { readonly type: 'nonempty'; readonly key: string; readonly isNonempty: boolean; readonly line: string }
  | { readonly type: 'resource'; readonly op: Operand; readonly rtype: string; readonly isResource: boolean; readonly line: string }
  | { readonly type: 'logicalid'; readonly op: Operand; readonly isLogicalId: boolean; readonly line: string }
  | { readonly type: 'in'; readonly op: Operand; readonly vals: Literal[]; readonly line: string }
  | { readonly type: 'notin'; readonly op: Operand; readonly vals: Literal[]; readonly line: string }
  | { readonly type: 'cmp'; readonly lo: Operand; readonly op: string; readonly ro: Operand; readonly line: string }
  | { readonly type: 'strpred'; readonly op: Operand; readonly fn: 'contains' | 'startswith' | 'endswith'; readonly arg: string | Operand; readonly negated: boolean; readonly line: string }
  | { readonly type: 'regex'; readonly op: Operand; readonly parsed: ParsedRegex; readonly pattern: string; readonly negated: boolean; readonly line: string };

export class Alternative {
  readonly bindings = new Map<string, Operand>();
  readonly constraints: Constraint[] = [];
  readonly ignored: string[] = [];
  readonly notes: string[] = [];
  readonly splitDefs = new Map<string, SplitDef>();
  /** Variable -> object identity key (for field reads through the variable). */
  readonly objectBindings = new Map<string, string>();
  /** `var.field` / `var[idx]` -> operand (object/array literal and element fields). */
  readonly fieldBindings = new Map<string, Operand>();
  /** Variable -> collection identity (count/nonempty linking). */
  readonly collectionBindings = new Map<string, string>();
  /** Variable -> finite literal set it was bound to. */
  readonly literalSets = new Map<string, Literal[]>();
  /** Resource variable -> resource type, where the alternative proves it. */
  readonly resourceTypes = new Map<string, string>();
  private readonly nonemptyFacts = new Map<string, boolean[]>();
  private readonly elemOccurrence = new Map<string, number>();
  private readonly consts: Map<string, ConstValue>;
  private litNoteRecorded = false;
  private finalized = false;

  constructor(
    private readonly setConsts: Map<string, Literal['v'][]> = new Map(),
    ctx?: ScanContext,
  ) {
    this.consts = ctx ? ctx.consts : new Map();
    if (!ctx) {
      for (const [name, vals] of setConsts) {
        this.consts.set(name, {
          t: 'set',
          items: vals.map((v) => ({ t: 'scalar' as const, v })),
        });
      }
    }
  }

  private noteLitModelled(): void {
    if (this.litNoteRecorded) return;
    this.litNoteRecorded = true;
    this.notes.push('_pf_*_lit modelled as the underlying value operand '
      + '(the not-a-resource-logical-id guard is subsumed by the resolve() abstraction)');
  }

  valueKey(obj: string, key: string): string {
    return `${obj.trim()}|${key}`;
  }

  /** Join an object identity key with a field name. */
  joinKey(objectKey: string, field: string): string {
    return objectKey.includes('|') ? `${objectKey}.${field}` : `${objectKey}|${field}`;
  }

  /** Stable identity string for an operand (used to key split defs and guards). */
  operandId(op: Operand): string {
    switch (op.kind) {
      case 'lit': return `lit:${op.lit.t}:${JSON.stringify(op.lit.v)}`;
      case 'splitcoll': return `splitcoll:${op.defId}`;
      case 'split': return `${op.defId}[${op.index}]`;
      case 'lower': return `lower(${this.operandId(op.source)})`;
      case 'upper': return `upper(${this.operandId(op.source)})`;
      case 'strcat': return `concat(${op.parts.map((p) => this.operandId(p)).join(',')})`;
      case 'trim': return `trim_${op.fn}(${this.operandId(op.source)},${JSON.stringify(op.arg)})`;
      case 'substr': return `substr(${this.operandId(op.source)},${op.start},${op.len})`;
      case 'replace': return `replace(${this.operandId(op.source)},${JSON.stringify(op.from)},${JSON.stringify(op.to)})`;
      case 'defaulted': return `defaulted:${op.key}`;
      default: return `${op.kind}:${op.key}`;
    }
  }

  private registerSplit(source: Operand, sep: string): string {
    const defId = `split(${this.operandId(source)}, ${JSON.stringify(sep)})`;
    if (!this.splitDefs.has(defId)) this.splitDefs.set(defId, { source, sep });
    return defId;
  }

  private static isStringSource(op: Operand): boolean {
    return op.kind === 'value' || op.kind === 'free' || op.kind === 'split'
      || op.kind === 'lower' || op.kind === 'upper' || op.kind === 'strcat'
      || op.kind === 'trim' || op.kind === 'substr' || op.kind === 'replace'
      || op.kind === 'defaulted'
      || (op.kind === 'lit' && op.lit.t === 'str');
  }

  /** The literal an expression is bound to, if statically known. */
  literalOf(exprRaw: string): Literal | null {
    const expr = exprRaw.trim();
    const lit = parseLiteral(expr);
    if (lit) return lit;
    const op = this.resolveOperand(expr);
    if (op && op.kind === 'lit') return op.lit;
    const s = this.evalStringExpr(expr);
    return s !== null ? { t: 'str', v: s } : null;
  }

  /** Evaluate a string expression built only from literals, or null. */
  evalStringExpr(exprRaw: string): string | null {
    const expr = exprRaw.trim();
    const lit = parseLiteral(expr);
    if (lit && lit.t === 'str') return lit.v;
    const sprintfVal = evalSprintfText(expr);
    if (sprintfVal !== null) return sprintfVal;
    // sprintf with bound-literal arguments
    const sp = parseCallArgs(expr, 'sprintf');
    if (sp && sp.length === 2) {
      const fmt = this.literalOf(sp[0]);
      const arrText = sp[1].trim();
      if (fmt && fmt.t === 'str' && arrText.startsWith('[') && arrText.endsWith(']')) {
        const vals: Literal[] = [];
        let ok = true;
        const inner = arrText.slice(1, -1).trim();
        if (inner !== '') {
          for (const t of splitTop(inner)) {
            const v = this.literalOf(t);
            if (!v) { ok = false; break; }
            vals.push(v);
          }
        }
        if (ok) {
          const rebuilt = `sprintf(${JSON.stringify(fmt.v)}, [${vals.map(
            (v) => (v.t === 'str' ? JSON.stringify(v.v) : String(v.v)),
          ).join(', ')}])`;
          return evalSprintfText(rebuilt);
        }
      }
      return null;
    }
    const cc = parseCallArgs(expr, 'concat');
    if (cc && cc.length === 2) {
      const sep = this.literalOf(cc[0]);
      const arrText = cc[1].trim();
      if (sep && sep.t === 'str' && arrText.startsWith('[') && arrText.endsWith(']')) {
        const parts: string[] = [];
        const inner = arrText.slice(1, -1).trim();
        if (inner !== '') {
          for (const t of splitTop(inner)) {
            const v = this.literalOf(t);
            if (!v || v.t !== 'str') return null;
            parts.push(v.v);
          }
        }
        return parts.join(sep.v);
      }
      return null;
    }
    for (const fn of ['lower', 'upper', 'trim_space'] as const) {
      const args = parseCallArgs(expr, fn);
      if (args && args.length === 1) {
        const inner = this.evalStringExpr(args[0]);
        if (inner === null || !isAscii(inner)) return null;
        return fn === 'lower' ? inner.toLowerCase()
          : fn === 'upper' ? inner.toUpperCase() : inner.trim();
      }
    }
    for (const fn of ['trim_prefix', 'trim_suffix'] as const) {
      const args = parseCallArgs(expr, fn);
      if (args && args.length === 2) {
        const inner = this.evalStringExpr(args[0]);
        const arg = this.literalOf(args[1]);
        if (inner === null || !arg || arg.t !== 'str') return null;
        return fn === 'trim_prefix'
          ? (inner.startsWith(arg.v) ? inner.slice(arg.v.length) : inner)
          : (inner.endsWith(arg.v) ? inner.slice(0, inner.length - arg.v.length) : inner);
      }
    }
    return null;
  }

  /**
   * Object identity key for an expression denoting an object, or null.
   * Field reads join onto this key, so the same nested object reached
   * through props accessors, object.get chains, flatten_list elements
   * and comprehension elements shares one identity.
   */
  objectKeyOf(exprRaw: string): string | null {
    const expr = exprRaw.trim();
    const boundObject = this.objectBindings.get(expr);
    if (boundObject !== undefined) return boundObject;
    if (/^[A-Za-z_]\w*$/.test(expr)) {
      return this.objectBindings.get(expr) ?? expr;
    }
    const fieldOp = this.fieldBindings.get(expr);
    if (fieldOp && fieldOp.kind === 'object') return fieldOp.key;
    const resProps = /^input\.resources\[([^\]]+)\]\.properties$/.exec(expr);
    if (resProps) return `${resProps[1].trim()}|Properties`;
    const resObj = /^input\.resources\[([^\]]+)\]$/.exec(expr);
    if (resObj) return `resource:${resObj[1].trim()}`;
    const propsCall = /^_pf_\w*_props\(\s*([\w.]+)\s*\)$/.exec(expr);
    if (propsCall) return `${propsCall[1]}|Properties`;
    const getArgs = parseCallArgs(expr, 'object.get');
    if (getArgs && getArgs.length >= 2) {
      const key = this.literalOf(getArgs[1]);
      if (key && key.t === 'str') {
        if (/^input\.resources\[[^\]]+\]$/.test(getArgs[0].trim()) && key.v === 'properties') {
          const name = /^input\.resources\[([^\]]+)\]$/.exec(getArgs[0].trim())![1].trim();
          return `${name}|Properties`;
        }
        const base = this.objectKeyOf(getArgs[0]);
        return base === null ? null : this.joinKey(base, key.v);
      }
      return null;
    }
    const ovalArgs = parseCallArgs(expr, '_pf_oval');
    if (ovalArgs && ovalArgs.length === 2) {
      const key = this.literalOf(ovalArgs[1]);
      const base = key && key.t === 'str' ? this.objectKeyOf(ovalArgs[0]) : null;
      return base === null || !key || key.t !== 'str' ? null : this.joinKey(base, key.v);
    }
    const resolveArgs = parseCallArgs(expr, 'resolve');
    if (resolveArgs && resolveArgs.length === 2 && /^[\w.]+$/.test(resolveArgs[0].trim())) {
      const p = this.literalOf(resolveArgs[1]);
      if (p && p.t === 'str') return this.valueKey(resolveArgs[0].trim(), p.v);
      return null;
    }
    const unmarshal = parseCallArgs(expr, 'json.unmarshal');
    if (unmarshal && unmarshal.length === 1) {
      const src = this.resolveOperand(unmarshal[0]);
      return `json:${src ? this.operandId(src) : unmarshal[0].trim()}`;
    }
    // Nested getter chains: _pf_batch_oget(_pf_batch_get(name, "Eks"), "Ns")
    // — the inner getter's value key is the outer object's identity.
    if (/^_pf_\w+\(/.test(expr)) {
      const op = this.resolveOperand(expr);
      if (op && (op.kind === 'value' || op.kind === 'defaulted' || op.kind === 'object')) {
        return op.key;
      }
      return null;
    }
    const fieldM = /^(.+)\.([A-Za-z_]\w*)$/.exec(expr);
    if (fieldM) {
      const base = this.objectKeyOf(fieldM[1]);
      if (base === null) return null;
      if (base.startsWith('resource:') && fieldM[2] === 'properties') {
        return `${base.slice('resource:'.length)}|Properties`;
      }
      return this.joinKey(base, fieldM[2]);
    }
    if (/^[\w.\[\]]+$/.test(expr)) return expr;
    return null;
  }

  /** split(SRC, "sep") as a whole array: a 'splitcoll' operand, or null if unmodelled. */
  splitArrayOperand(expr: string): Operand | null {
    const args = parseCallArgs(expr, 'split');
    if (!args || args.length !== 2) return null;
    const src = this.resolveOperand(args[0]);
    if (!src || !Alternative.isStringSource(src)) return null;
    const sepLit = this.literalOf(args[1]);
    const sep = sepLit && sepLit.t === 'str' ? sepLit.v : null;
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

  /** lower()/upper(): ASCII case folding of the source operand. */
  caseOperand(expr: string, fn: 'lower' | 'upper'): Operand | null {
    const args = parseCallArgs(expr, fn);
    if (!args || args.length !== 1) return null;
    const src = this.resolveOperand(args[0]);
    if (!src) return null;
    if (src.kind === 'lit') {
      // A literal source folds exactly iff it is ASCII; a non-ASCII literal
      // may fold differently under Unicode rules, so it stays unmodelled.
      if (src.lit.t === 'str' && isAscii(src.lit.v)) {
        return {
          kind: 'lit',
          lit: { t: 'str', v: fn === 'lower' ? src.lit.v.toLowerCase() : src.lit.v.toUpperCase() },
        };
      }
      return null;
    }
    if (Alternative.isStringSource(src) && src.kind !== 'defaulted') {
      return { kind: fn, source: src };
    }
    return null;
  }

  /** String-building operands: concat, sprintf with variable parts, trim, substring, replace. */
  stringBuildOperand(expr: string): Operand | null {
    const cc = parseCallArgs(expr, 'concat');
    if (cc && cc.length === 2) {
      const sep = this.literalOf(cc[0]);
      const arrText = cc[1].trim();
      if (sep && sep.t === 'str' && arrText.startsWith('[') && arrText.endsWith(']')) {
        const parts: Operand[] = [];
        const inner = arrText.slice(1, -1).trim();
        if (inner !== '') {
          const items = splitTop(inner);
          for (let idx = 0; idx < items.length; idx++) {
            if (idx > 0 && sep.v !== '') parts.push({ kind: 'lit', lit: { t: 'str', v: sep.v } });
            const op = this.resolveOperand(items[idx]);
            if (!op || !Alternative.isStringSource(op)) return null;
            parts.push(op);
          }
        }
        return { kind: 'strcat', parts };
      }
      return null;
    }
    const sp = parseCallArgs(expr, 'sprintf');
    if (sp && sp.length === 2) {
      const fmt = this.literalOf(sp[0]);
      const arrText = sp[1].trim();
      if (!fmt || fmt.t !== 'str' || !arrText.startsWith('[') || !arrText.endsWith(']')) {
        return null;
      }
      const argTexts = arrText.slice(1, -1).trim() === ''
        ? [] : splitTop(arrText.slice(1, -1));
      const parts: Operand[] = [];
      let ai = 0;
      let buf = '';
      const flush = (): void => {
        if (buf) { parts.push({ kind: 'lit', lit: { t: 'str', v: buf } }); buf = ''; }
      };
      for (let i = 0; i < fmt.v.length; i++) {
        if (fmt.v[i] !== '%') { buf += fmt.v[i]; continue; }
        const verb = fmt.v[i + 1];
        if (verb === '%') { buf += '%'; i += 1; continue; }
        if (verb !== 'v' && verb !== 's' && verb !== 'd') return null;
        if (ai >= argTexts.length) return null;
        const op = this.resolveOperand(argTexts[ai]);
        ai += 1;
        if (!op) return null;
        flush();
        if (verb === 'd') {
          if (op.kind === 'lit' && op.lit.t === 'int') parts.push({ kind: 'lit', lit: { t: 'str', v: String(op.lit.v) } });
          else if (op.kind === 'num' || op.kind === 'free') parts.push(op);
          else return null;
        } else if (Alternative.isStringSource(op)) {
          parts.push(op);
        } else if (op.kind === 'num' || op.kind === 'free') {
          parts.push(op);
        } else {
          return null;
        }
        i += 1;
      }
      flush();
      if (ai !== argTexts.length) return null;
      return { kind: 'strcat', parts };
    }
    for (const fn of ['trim_prefix', 'trim_suffix'] as const) {
      const args = parseCallArgs(expr, fn);
      if (args && args.length === 2) {
        const src = this.resolveOperand(args[0]);
        const arg = this.literalOf(args[1]);
        if (!src || !Alternative.isStringSource(src) || !arg || arg.t !== 'str') return null;
        return { kind: 'trim', fn: fn === 'trim_prefix' ? 'prefix' : 'suffix', arg: arg.v, source: src };
      }
    }
    const ts = parseCallArgs(expr, 'trim_space');
    if (ts && ts.length === 1) {
      const src = this.resolveOperand(ts[0]);
      if (!src || !Alternative.isStringSource(src)) return null;
      return { kind: 'trim', fn: 'space', arg: '', source: src };
    }
    const sub = parseCallArgs(expr, 'substring');
    if (sub && sub.length === 3) {
      const src = this.resolveOperand(sub[0]);
      const start = this.literalOf(sub[1]);
      const len = this.literalOf(sub[2]);
      if (!src || !Alternative.isStringSource(src)
        || !start || start.t !== 'int' || !len || len.t !== 'int') return null;
      return { kind: 'substr', source: src, start: start.v, len: len.v };
    }
    const rep = parseCallArgs(expr, 'replace');
    if (rep && rep.length === 3) {
      const src = this.resolveOperand(rep[0]);
      const from = this.literalOf(rep[1]);
      const to = this.literalOf(rep[2]);
      if (!src || !Alternative.isStringSource(src)
        || !from || from.t !== 'str' || !to || to.t !== 'str' || from.v === '') return null;
      return { kind: 'replace', source: src, from: from.v, to: to.v };
    }
    return null;
  }

  /** Collection identity text for count/nonempty linking. */
  collectionIdentityOf(exprRaw: string): string {
    const expr = exprRaw.trim().replace(/\s+/g, ' ');
    if (/^[A-Za-z_]\w*$/.test(expr)) {
      return this.collectionBindings.get(expr) ?? expr;
    }
    const flatten = parseCallArgs(expr, 'flatten_list');
    if (flatten && flatten.length === 2) {
      const p = this.literalOf(flatten[1]);
      if (p && p.t === 'str') return `flatten_list(${flatten[0].trim()}, ${JSON.stringify(p.v)})`;
    }
    const getArgs = parseCallArgs(expr, 'object.get');
    if (getArgs && getArgs.length >= 2) {
      const key = this.literalOf(getArgs[1]);
      const base = key && key.t === 'str' ? this.objectKeyOf(getArgs[0]) : null;
      if (base !== null && key && key.t === 'str') return this.joinKey(base, key.v);
    }
    const resolveArgs = parseCallArgs(expr, 'resolve');
    if (resolveArgs && resolveArgs.length === 2) {
      const p = this.literalOf(resolveArgs[1]);
      if (p && p.t === 'str') return this.valueKey(resolveArgs[0].trim(), p.v);
    }
    return expr;
  }

  /** Return an operand descriptor for an operand expr. */
  resolveOperand(exprRaw: string): Operand | null {
    const expr = exprRaw.trim();
    const lit = parseLiteral(expr);
    if (lit) return { kind: 'lit', lit };
    if (expr === 'data.cdk_preflight.deploy_region') return { kind: 'free', key: 'deploy_region' };
    if (expr === 'data.cdk_preflight.deploy_account') return { kind: 'free', key: 'deploy_account' };
    // Literal extraction helpers (see the header note): modelled as the
    // underlying value operand. Two-argument forms are an allowlist of
    // verified definition shapes; the one-argument _pf_s3lib_lit is the
    // identity on a literal string.
    let m = /^(_pf_\w*lit)\(\s*([\w.]+)\s*,\s*(.+)\)$/.exec(expr);
    if (m && LIT2_HELPERS.has(m[1])) {
      const p = this.literalOf(m[3]);
      if (p && p.t === 'str') {
        this.noteLitModelled();
        return { kind: 'value', key: this.valueKey(m[2], p.v) };
      }
      return null;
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
    m = /^_pf_num\(\s*([\w.]+)\s*,\s*(.+)\)$/.exec(expr);
    if (m) {
      const p = this.literalOf(m[2]);
      if (p && p.t === 'str') return { kind: 'num', key: this.valueKey(m[1], p.v) };
      return null;
    }
    const onumArgs = parseCallArgs(expr, '_pf_onum');
    if (onumArgs && onumArgs.length === 2) {
      const k = this.literalOf(onumArgs[1]);
      const base = k && k.t === 'str' ? this.objectKeyOf(onumArgs[0]) : null;
      if (base !== null && k && k.t === 'str') {
        return { kind: 'num', key: this.joinKey(base, k.v) };
      }
      return null;
    }
    const getHelperM = /^(_pf_\w+)\(/.exec(expr);
    if (getHelperM && (OGET_HELPERS.has(getHelperM[1]) || RGET_HELPERS.has(getHelperM[1]))) {
      const args = parseCallArgs(expr, getHelperM[1]);
      if (!args || args.length !== 2) return null;
      const k = this.literalOf(args[1]);
      if (!k || k.t !== 'str') return null;
      if (RGET_HELPERS.has(getHelperM[1])) {
        return { kind: 'value', key: this.valueKey(args[0].trim(), `Properties.${k.v}`) };
      }
      const base = this.objectKeyOf(args[0]);
      return base === null ? null : { kind: 'value', key: this.joinKey(base, k.v) };
    }
    m = /^_pf_ecs_cget\(\s*([\w.]+)\s*,\s*(.+)\)$/.exec(expr);
    if (m) {
      const k = this.literalOf(m[2]);
      const base = k && k.t === 'str' ? this.objectKeyOf(`${m[1]}.value`) : null;
      return base === null || !k || k.t !== 'str'
        ? null : { kind: 'value', key: this.joinKey(base, k.v) };
    }
    if (/^_pf_default\(/.test(expr)) {
      return { kind: 'free', key: `default:${expr}` };
    }
    // coerce_to_bool(resolve(...)): the boolean reading of the value.
    const coerce = parseCallArgs(expr, 'coerce_to_bool');
    if (coerce && coerce.length === 1) {
      return this.resolveOperand(coerce[0]);
    }
    // _pf_ll_raw(name, "Properties.X"): the raw value at the path, or
    // the absent sentinel when the path is not written.
    const llRaw = parseCallArgs(expr, '_pf_ll_raw');
    if (llRaw && llRaw.length === 2 && /^[\w.]+$/.test(llRaw[0].trim())) {
      const p = this.literalOf(llRaw[1]);
      if (p && p.t === 'str') {
        return { kind: 'value', key: this.valueKey(llRaw[0].trim(), p.v) };
      }
      return null;
    }
    // resolve(name, path) with a literal/bound/built path
    const resolveArgs = parseCallArgs(expr, 'resolve');
    if (resolveArgs && resolveArgs.length === 2 && /^[\w.]+$/.test(resolveArgs[0].trim())) {
      const p = this.literalOf(resolveArgs[1]);
      if (p && p.t === 'str') {
        return { kind: 'value', key: this.valueKey(resolveArgs[0].trim(), p.v) };
      }
      return null;
    }
    // object.get / _pf_oval with a literal/bound key or key path
    const getArgs = parseCallArgs(expr, 'object.get') ?? parseCallArgs(expr, '_pf_oval');
    if (getArgs && getArgs.length >= 2) {
      const objExpr = getArgs[0];
      let keyPath: string | null = null;
      const keyLit = this.literalOf(getArgs[1]);
      if (keyLit && keyLit.t === 'str') {
        keyPath = keyLit.v;
      } else if (getArgs[1].trim().startsWith('[') && getArgs[1].trim().endsWith(']')) {
        const parts: string[] = [];
        let ok = true;
        for (const t of splitTop(getArgs[1].trim().slice(1, -1))) {
          const v = this.literalOf(t);
          if (v && v.t === 'str') parts.push(v.v);
          else if (v && v.t === 'int') parts.push(String(v.v));
          else { ok = false; break; }
        }
        if (ok && parts.length) keyPath = parts.join('.');
      }
      if (keyPath === null) return null;
      if (/^input\.resources\[[^\]]+\]$/.test(objExpr.trim()) && keyPath === 'properties') {
        const name = /^input\.resources\[([^\]]+)\]$/.exec(objExpr.trim())![1].trim();
        return { kind: 'object', key: `${name}|Properties` };
      }
      const base = this.objectKeyOf(objExpr);
      if (base === null) return null;
      const key = this.joinKey(base, keyPath);
      const dfltText = getArgs.length >= 3 ? getArgs[2].trim() : null;
      if (dfltText === null || [`"${ABSENT}"`, 'null', '[]', '{}'].includes(dfltText)) {
        return { kind: 'value', key };
      }
      const dflt = this.literalOf(dfltText);
      return { kind: 'defaulted', key, dflt };
    }
    const se = this.splitElementOperand(expr);
    if (se) return se;
    const sa = this.splitArrayOperand(expr);
    if (sa) return sa;
    const lw = this.caseOperand(expr, 'lower');
    if (lw) return lw;
    const uw = this.caseOperand(expr, 'upper');
    if (uw) return uw;
    const sb = this.stringBuildOperand(expr);
    if (sb) return sb;
    // _pf_tonum(EXPR) / to_number(EXPR)
    const tn = parseCallArgs(expr, '_pf_tonum') ?? parseCallArgs(expr, 'to_number');
    if (tn && tn.length === 1) {
      const inner = this.resolveOperand(tn[0]);
      if (inner && (inner.kind === 'value' || inner.kind === 'defaulted')) {
        return { kind: 'num', key: inner.key };
      }
      if (inner && inner.kind === 'lit' && inner.lit.t === 'int') return inner;
      return { kind: 'free', key: `num:${tn[0].trim()}` };
    }
    // count(EXPR): split decomposition, string length, or a collection
    // count keyed by collection identity (linked to nonempty facts).
    const cnt = parseCallArgs(expr, 'count');
    if (cnt && cnt.length === 1) {
      const arg = cnt[0].trim();
      const arr = this.splitArrayOperand(arg);
      if (arr && arr.kind === 'splitcoll') return { kind: 'num', key: `splitcount:${arr.defId}` };
      if (/^\w+$/.test(arg)) {
        const b = this.bindings.get(arg);
        if (b && b.kind === 'splitcoll') return { kind: 'num', key: `splitcount:${b.defId}` };
      }
      const argOp = this.resolveOperand(arg);
      if (argOp && Alternative.isStringSource(argOp) && argOp.kind !== 'lit') {
        return { kind: 'num', key: `strlen:${this.operandId(argOp)}` };
      }
      return { kind: 'num', key: `count:${this.collectionIdentityOf(arg)}` };
    }
    // Constant reference / table field / index
    const constVal = parseConstExpr(expr, this.consts);
    if (constVal !== null) {
      if (constVal.t === 'scalar') {
        const l = valueToLiteral(constVal.v);
        return l ? { kind: 'lit', lit: l } : { kind: 'free', key: `const:${expr}` };
      }
      if (constVal.t === 'set' || constVal.t === 'array' || constVal.t === 'resources') {
        return { kind: 'coll', key: expr };
      }
      return { kind: 'object', key: `const:${expr}` };
    }
    // Field access / index access
    const fieldOp = this.fieldBindings.get(expr);
    if (fieldOp) return fieldOp;
    const fieldM = /^(.+)\.([A-Za-z_]\w*)$/.exec(expr);
    if (fieldM && !/^\d+$/.test(fieldM[1])) {
      const base = this.objectKeyOf(fieldM[1]);
      if (base !== null) {
        if (base.startsWith('resource:') && fieldM[2] === 'properties') {
          return { kind: 'object', key: `${base.slice('resource:'.length)}|Properties` };
        }
        return { kind: 'value', key: this.joinKey(base, fieldM[2]) };
      }
    }
    const indexM = /^(.+)\[\s*(.+?)\s*\]$/.exec(expr);
    if (indexM) {
      const keyLit = this.literalOf(indexM[2]);
      const base = this.objectKeyOf(indexM[1]);
      if (base !== null && keyLit && (keyLit.t === 'str' || keyLit.t === 'int')) {
        return { kind: 'value', key: this.joinKey(base, String(keyLit.v)) };
      }
      return { kind: 'free', key: `table:${expr}` };
    }
    if (/^[A-Za-z_]\w*$/.test(expr)) {
      if (this.bindings.has(expr)) return this.bindings.get(expr)!;
      if (this.objectBindings.has(expr)) {
        return { kind: 'object', key: this.objectBindings.get(expr)! };
      }
      if (this.collectionBindings.has(expr)) {
        return { kind: 'coll', key: this.collectionBindings.get(expr)! };
      }
      return { kind: 'free', key: expr };
    }
    if (/^[\w.\[\]]+$/.test(expr)) {
      if (this.bindings.has(expr)) return this.bindings.get(expr)!;
      // The value of a flatten_list element itself (`c.value`) when the
      // iteration was not registered (crossrule local extraction).
      if (/\.value$/.test(expr)) return { kind: 'value', key: expr };
      return { kind: 'free', key: expr };
    }
    return null;
  }

  private nextOccurrence(identity: string): number {
    const n = this.elemOccurrence.get(identity) ?? 0;
    this.elemOccurrence.set(identity, n + 1);
    return n;
  }

  private noteNonempty(identity: string, isNonempty: boolean): void {
    if (!this.nonemptyFacts.has(identity)) this.nonemptyFacts.set(identity, []);
    this.nonemptyFacts.get(identity)!.push(isNonempty);
  }

  /**
   * Emit nonempty constraints from recorded facts. Iteration/witness
   * facts alone are weak (a lone iteration must not manufacture SAT);
   * they are emitted only when an emptiness fact for the same
   * collection exists to contradict them. Emptiness facts (count == 0)
   * are decisive on their own.
   */
  finalize(): void {
    if (this.finalized) return;
    this.finalized = true;
    for (const [identity, facts] of this.nonemptyFacts) {
      if (!facts.includes(false)) continue;
      for (const f of facts) {
        this.constraints.push({
          type: 'nonempty',
          key: identity,
          isNonempty: f,
          line: `__pf_nonempty(${JSON.stringify(identity)}) == ${f}`,
        });
      }
    }
  }

  /** Does evaluating this RHS require the resolved value to be present? */
  private bindingImpliesPresence(rhs: string): boolean {
    if (/^resolve\(/.test(rhs)) return true;
    if (/^_pf_oval\(/.test(rhs)) return true;
    const m = /^(_pf_\w+)\(/.exec(rhs);
    if (m && (OGET_HELPERS.has(m[1]) || RGET_HELPERS.has(m[1])
      || LIT2_HELPERS.has(m[1]) || m[1] === '_pf_s3lib_lit'
      || m[1] === '_pf_ecs_cget' || m[1] === '_pf_num')) return true;
    // Field access o.K is undefined when K is absent (but not c.value /
    // c.index element fields, which are always present on an element).
    if (/^[\w.]+\.[A-Za-z_]\w*$/.test(rhs)
      && !/\.(value|index)$/.test(rhs)) return true;
    return false;
  }

  addBinding(ident: string, rhsRaw: string): boolean {
    const rhs = rhsRaw.trim();
    // Object literal: field bindings for ident.field reads.
    if (rhs.startsWith('{') && rhs.endsWith('}') && scanParen(rhs, 0) === rhs.length - 1
      && !isComprehensionInner(rhs.slice(1, -1))) {
      const inner = rhs.slice(1, -1).trim();
      let isObject = inner === '';
      if (inner !== '') {
        isObject = true;
        for (const part of splitTop(inner)) {
          const kv = splitTopOnce(part, ':');
          if (!kv) { isObject = false; break; }
          const keyLit = parseLiteral(kv[0].trim());
          const key = keyLit && keyLit.t === 'str' ? keyLit.v
            : /^[A-Za-z_]\w*$/.test(kv[0].trim()) ? kv[0].trim() : null;
          if (key === null) { isObject = false; break; }
          const valOp = this.resolveOperand(kv[1]);
          if (valOp) this.fieldBindings.set(`${ident}.${key}`, valOp);
        }
      }
      if (isObject) {
        this.objectBindings.set(ident, `objlit:${ident}`);
        this.bindings.set(ident, { kind: 'object', key: `objlit:${ident}` });
        return true;
      }
      // Set literal
      const vals = splitTop(inner)
        .map((t) => this.literalOf(t))
        .filter((v): v is Literal => v !== null);
      if (vals.length) this.literalSets.set(ident, vals);
      this.collectionBindings.set(ident, rhs.replace(/\s+/g, ' '));
      this.bindings.set(ident, { kind: 'coll', key: rhs.replace(/\s+/g, ' ') });
      return true;
    }
    // Array literal / comprehension / union: collection binding.
    if ((rhs.startsWith('[') && rhs.endsWith(']'))
      || (rhs.startsWith('{') && rhs.endsWith('}'))) {
      if (rhs.startsWith('[') && !isComprehensionInner(rhs.slice(1, -1))) {
        splitTop(rhs.slice(1, -1)).forEach((item, idx) => {
          const op = this.resolveOperand(item);
          if (op) this.fieldBindings.set(`${ident}[${idx}]`, op);
        });
        const vals = splitTop(rhs.slice(1, -1))
          .map((t) => this.literalOf(t))
          .filter((v): v is Literal => v !== null);
        if (vals.length) this.literalSets.set(ident, vals);
      }
      this.collectionBindings.set(ident, rhs.replace(/\s+/g, ' '));
      this.bindings.set(ident, { kind: 'coll', key: rhs.replace(/\s+/g, ' ') });
      return true;
    }
    // Finite-table index with a literal key the table does not carry:
    // the binding is undefined, so this alternative can never fire.
    // (A variable key branches over entries during expansion; a literal
    // key present in the table resolves to the entry value.)
    const tableIdxM = /^(_pf_\w+)\[\s*(.+)\s*\]$/.exec(rhs);
    if (tableIdxM) {
      const table = this.consts.get(tableIdxM[1]);
      const keyLit = this.literalOf(tableIdxM[2]);
      if (table && table.t === 'object' && keyLit && keyLit.t === 'str'
        && !table.entries.some(([k]) => k === keyLit.v)) {
        this.constraints.push({
          type: 'cmp',
          lo: { kind: 'lit', lit: { t: 'int', v: 0 } },
          op: '==',
          ro: { kind: 'lit', lit: { t: 'int', v: 1 } },
          line: `${ident} := ${rhs} (finite table has no key ${JSON.stringify(keyLit.v)}: binding undefined)`,
        });
        this.bindings.set(ident, { kind: 'free', key: ident });
        return true;
      }
    }
    const r = this.resolveOperand(rhs);
    if (r !== null) {
      this.bindings.set(ident, r);
      if (r.kind === 'object') this.objectBindings.set(ident, r.key);
      if (r.kind === 'value' || r.kind === 'defaulted') {
        // The bound value may itself be a nested object/list: register
        // its identity so field reads and iterations join onto the path.
        this.objectBindings.set(ident, r.key);
        this.collectionBindings.set(ident, r.key);
      }
      if (r.kind === 'coll') this.collectionBindings.set(ident, r.key);
      if (r.kind === 'value' && this.bindingImpliesPresence(rhs)) {
        // `v := _pf_lit(name, path)` / `v := resolve(name, path)` /
        // `v := _pf_x_get(o, "K")`: the binding is only defined when the
        // property is present, so presence is implied even if v is
        // never compared. Weak: it discriminates alternatives (and
        // cross-rule pairs) without by itself manufacturing SAT.
        // object.get with a default is excluded (always defined).
        this.constraints.push({
          type: 'present', key: r.key, isPresent: true, weak: ident !== '_',
        });
      }
      return true;
    }
    // Variable alias: copy object/collection/field bindings.
    if (/^[A-Za-z_]\w*$/.test(rhs)) {
      if (this.objectBindings.has(rhs)) {
        this.objectBindings.set(ident, this.objectBindings.get(rhs)!);
      }
      if (this.collectionBindings.has(rhs)) {
        this.collectionBindings.set(ident, this.collectionBindings.get(rhs)!);
      }
      if (this.literalSets.has(rhs)) this.literalSets.set(ident, this.literalSets.get(rhs)!);
      for (const [k, v] of this.fieldBindings) {
        if (k.startsWith(`${rhs}.`) || k.startsWith(`${rhs}[`)) {
          this.fieldBindings.set(ident + k.slice(rhs.length), v);
        }
      }
      this.bindings.set(ident, { kind: 'free', key: rhs });
      return true;
    }
    if (/flatten_list\(/.test(rhs)) {
      const identity = this.collectionIdentityOf(rhs);
      this.collectionBindings.set(ident, identity);
      this.bindings.set(ident, { kind: 'coll', key: identity });
      return true;
    }
    // Opaque RHS (unexpanded helper call etc.): bind a consistent free
    // operand so later lines share it, but report the line as ignored.
    this.bindings.set(ident, { kind: 'free', key: `expr:${rhs.replace(/\s+/g, ' ')}` });
    return false;
  }

  /** Register a `some pattern in coll` line's element bindings. Returns handled. */
  private registerSome(line: string): boolean {
    const some = parseSomeLine(line);
    if (!some) return false;
    const { pattern, coll } = some;
    const keyVar = some.keyVar;
    // Resource enumeration
    const resArgs = parseCallArgs(coll, 'resources_of_type');
    if (resArgs && resArgs.length === 1) {
      const t = this.literalOf(resArgs[0]);
      if (t && t.t === 'str' && /^[A-Za-z_]\w*$/.test(pattern)) {
        this.resourceTypes.set(pattern, t.v);
      }
      return true;
    }
    if (coll === 'input.resources' && keyVar && /^[A-Za-z_]\w*$/.test(pattern)) {
      this.objectBindings.set(pattern, `resource:${keyVar}`);
      return true;
    }
    const identity = this.collectionIdentityOf(coll);
    this.noteNonempty(identity, true);
    const elemObjectKey = (): string => {
      const flatten = parseCallArgs(coll, 'flatten_list');
      if (flatten && flatten.length === 2) {
        const p = this.literalOf(flatten[1]);
        if (p && p.t === 'str') {
          return `${flatten[0].trim()}|${p.v}[]@${this.nextOccurrence(identity)}`;
        }
      }
      if (identity.includes('|') || identity.includes('.')) {
        return `${identity}[]@${this.nextOccurrence(identity)}`;
      }
      return `elem:${pattern}`;
    };
    if (/^[A-Za-z_]\w*$/.test(pattern)) {
      const flatten = parseCallArgs(coll, 'flatten_list');
      if (flatten) {
        this.objectBindings.set(`${pattern}.value`, elemObjectKey());
        this.fieldBindings.set(`${pattern}.index`,
          { kind: 'num', key: `index:${pattern}` });
        this.fieldBindings.set(`${pattern}.value`,
          { kind: 'value', key: this.objectBindings.get(`${pattern}.value`)! });
      } else {
        const key = elemObjectKey();
        this.objectBindings.set(pattern, key);
        this.collectionBindings.set(pattern, key);
        if (!this.bindings.has(pattern)) {
          this.bindings.set(pattern, { kind: 'value', key });
        }
      }
      if (keyVar && !this.bindings.has(keyVar)) {
        this.bindings.set(keyVar, { kind: 'free', key: keyVar });
      }
      // Helper-call / constant collections that expansion could not
      // unfold stay visible as ignored lines.
      if (/^_pf_\w+(\(|$)/.test(coll)) return false;
      return true;
    }
    // Tuple pattern over a collection: generic field bindings.
    if (pattern.startsWith('[')) {
      splitTop(pattern.slice(1, -1)).forEach((p, idx) => {
        const v = p.trim();
        if (/^[A-Za-z_]\w*$/.test(v)) {
          const key = `${identity}[]@${this.nextOccurrence(identity)}[${idx}]`;
          this.objectBindings.set(v, key);
          if (!this.bindings.has(v)) this.bindings.set(v, { kind: 'value', key });
        }
      });
      if (/^_pf_\w+(\(|$)/.test(coll)) return false;
      return true;
    }
    return false;
  }

  parseLine(line: string): void {
    // Synthetic nonempty fact from expansion.
    let m = /^__pf_nonempty\(("(?:[^"\\]|\\.)*")\) == (true|false)$/.exec(line);
    if (m) {
      const identity = JSON.parse(m[1]) as string;
      this.noteNonempty(identity, m[2] === 'true');
      return;
    }
    // binding:  ident := rhs
    m = /^([\w]+)\s*:=\s*(.+)$/.exec(line);
    if (m) {
      if (!this.addBinding(m[1], m[2])) this.ignored.push(line);
      return;
    }
    // some pattern in collection
    if (line.startsWith('some ')) {
      if (!this.registerSome(line)) this.ignored.push(line);
      return;
    }
    // type guards: presence of the guarded value (positive form only;
    // the negated form also covers absence, so it stays unmodelled)
    m = /^is_(string|number|boolean|array|object)\((.+)\)$/.exec(line);
    if (m && scanParen(line, line.indexOf('(')) === line.length - 1) {
      const op = this.resolveOperand(m[2]);
      if (op && (op.kind === 'value' || op.kind === 'defaulted')) {
        this.constraints.push({ type: 'present', key: op.key, isPresent: true });
      } else if (op && op.kind === 'object' && op.key.includes('|')) {
        this.constraints.push({ type: 'present', key: op.key, isPresent: true });
      }
      return;
    }
    // Bare getter call as a statement (_pf_ecs_chas expands to
    // _pf_ecs_cget(c, "K"), _pf_x_has to _pf_x_get(o, "K")): defined
    // exactly when the field is present.
    m = /^(_pf_\w+)\(/.exec(line);
    if (m && (OGET_HELPERS.has(m[1]) || RGET_HELPERS.has(m[1])
      || m[1] === '_pf_ecs_cget')) {
      const op = this.resolveOperand(line);
      if (op && op.kind === 'value') {
        this.constraints.push({ type: 'present', key: op.key, isPresent: true });
        return;
      }
    }
    // Bare finite-table index (_pf_denied[t]): t is one of the keys.
    m = /^(_pf_\w+)\[\s*(.+)\s*\]$/.exec(line);
    if (m) {
      const table = this.consts.get(m[1]);
      if (table && table.t === 'object' && table.entries.length > 0) {
        const op = this.resolveOperand(m[2]);
        if (op) {
          this.constraints.push({
            type: 'in',
            op,
            vals: table.entries.map(([k]) => ({ t: 'str' as const, v: k })),
            line,
          });
          return;
        }
      }
    }
    // logical-id tests
    m = /^(not\s+)?input\.resources\[(.+)\]$/.exec(line);
    if (m) {
      const op = this.resolveOperand(m[2]);
      if (op) {
        this.constraints.push({
          type: 'logicalid', op, isLogicalId: m[1] === undefined, line,
        });
        return;
      }
      this.ignored.push(line);
      return;
    }
    // string predicates:  [not] contains|startswith|endswith(operand, arg)
    // (checked before the comparison branch: a literal containing an operator
    // character would otherwise be misparsed as a comparison)
    m = /^(not\s+)?(contains|startswith|endswith)\(/.exec(line);
    if (m) {
      const fn = m[2] as 'contains' | 'startswith' | 'endswith';
      const args = parseCallArgs(line.slice(m[1] ? m[1].length : 0), fn);
      if (args && args.length === 2) {
        const op = this.resolveOperand(args[0]);
        const argLit = this.literalOf(args[1]);
        const argOp = argLit && argLit.t === 'str' ? argLit.v : this.resolveOperand(args[1]);
        if (op && Alternative.isStringSource(op)
          && (typeof argOp === 'string'
            || (argOp !== null && Alternative.isStringSource(argOp)))) {
          this.constraints.push({
            type: 'strpred',
            op,
            fn,
            arg: argOp as string | Operand,
            negated: m[1] !== undefined,
            line,
          });
        } else {
          this.ignored.push(line);
        }
        return;
      }
    }
    // regex match:  [not] regex.match(pattern, operand); the pattern may
    // be a literal, a raw string, or a bound/constant literal.
    m = /^(not\s+)?regex\.match\(/.exec(line);
    if (m) {
      const args = parseCallArgs(line.slice(m[1] ? m[1].length : 0), 'regex.match');
      if (args && args.length === 2) {
        const pat = this.literalOf(args[0]);
        const op = this.resolveOperand(args[1]);
        const parsed = pat && pat.t === 'str' ? parseRegexPattern(pat.v) : null;
        if (op && parsed && Alternative.isStringSource(op)) {
          this.constraints.push({
            type: 'regex', op, parsed,
            pattern: pat && pat.t === 'str' ? pat.v : '',
            negated: m[1] !== undefined, line,
          });
        } else {
          this.ignored.push(line);
        }
        return;
      }
    }
    // membership forms
    const memM = /^(not\s+)?(.+?)\s+in\s+(.+)$/.exec(line);
    if (memM && !line.startsWith('every ')
      && !/(==|!=|<=|>=)/.test(memM[2])) {
      const negated = memM[1] !== undefined;
      const lhs = memM[2].trim();
      const coll = memM[3].trim();
      // x in resources_of_type("T") / resource-set constant
      const resArgs = parseCallArgs(coll, 'resources_of_type');
      const constVal = parseConstExpr(coll, this.consts);
      const rtype = resArgs && resArgs.length === 1
        ? this.literalOf(resArgs[0])
        : constVal && constVal.t === 'resources'
          ? { t: 'str' as const, v: constVal.rtype } : null;
      if (rtype && rtype.t === 'str') {
        const op = this.resolveOperand(lhs);
        if (op) {
          if (!negated && /^[A-Za-z_]\w*$/.test(lhs)) {
            this.resourceTypes.set(lhs, rtype.v);
          }
          this.constraints.push({
            type: 'resource', op, rtype: rtype.v, isResource: !negated, line,
          });
          return;
        }
      }
      // finite literal set / array / set constant / table keys / bound set
      let vals: Literal[] | null = null;
      if ((coll.startsWith('{') || coll.startsWith('['))
        && !isComprehensionInner(coll.slice(1, -1))) {
        vals = splitTop(coll.slice(1, -1))
          .map((t) => this.literalOf(t))
          .filter((v): v is Literal => v !== null);
      } else if (constVal && (constVal.t === 'set' || constVal.t === 'array')) {
        vals = constVal.items
          .map((it) => (it.t === 'scalar' ? valueToLiteral(it.v) : null))
          .filter((v): v is Literal => v !== null);
        if (vals.length !== constVal.items.length) vals = null;
      } else if (constVal && constVal.t === 'object') {
        vals = constVal.entries.map(([k]) => ({ t: 'str' as const, v: k }));
      } else if (/^[A-Za-z_]\w*$/.test(coll) && this.literalSets.has(coll)) {
        vals = this.literalSets.get(coll)!;
      } else {
        const keysArgs = parseCallArgs(coll, 'object.keys');
        if (keysArgs && keysArgs.length === 1) {
          const table = parseConstExpr(keysArgs[0], this.consts);
          if (table && table.t === 'object') {
            vals = table.entries.map(([k]) => ({ t: 'str' as const, v: k }));
          } else {
            // x in object.keys(obj): key presence when x is a literal
            const lhsLit = this.literalOf(lhs);
            const base = this.objectKeyOf(keysArgs[0]);
            if (!negated && lhsLit && lhsLit.t === 'str' && base !== null) {
              this.constraints.push({
                type: 'present', key: this.joinKey(base, lhsLit.v), isPresent: true,
              });
              return;
            }
            if (!negated) return; // key existence of a variable key: no constraint
          }
        }
      }
      if (vals !== null && vals.length) {
        const op = this.resolveOperand(lhs);
        if (op && op.kind !== 'coll' && op.kind !== 'splitcoll' && op.kind !== 'object') {
          this.constraints.push({ type: negated ? 'notin' : 'in', op, vals, line });
          return;
        }
        this.ignored.push(line);
        return;
      }
      // element witness in a list-valued property: "FARGATE" in resolve(...)
      if (!negated) {
        const identity = this.collectionIdentityOf(coll);
        const collOp = this.resolveOperand(coll);
        if (collOp && (collOp.kind === 'value' || collOp.kind === 'defaulted')) {
          const lhsOp = this.resolveOperand(lhs);
          if (lhsOp) {
            const elemKey = `${identity}[]@${this.nextOccurrence(identity)}`;
            this.noteNonempty(identity, true);
            this.constraints.push({ type: 'present', key: collOp.key, isPresent: true });
            this.constraints.push({
              type: 'cmp',
              lo: { kind: 'value', key: elemKey },
              op: '==',
              ro: lhsOp,
              line,
            });
            return;
          }
        }
      }
      this.ignored.push(line);
      return;
    }
    // negated set-constant membership:  not _pf_set[operand]
    m = /^not\s+(_pf_\w+)\[\s*(.+?)\s*\]$/.exec(line);
    if (m && this.setConsts.has(m[1])) {
      const op = this.resolveOperand(m[2]);
      const vals = (this.setConsts.get(m[1]) ?? [])
        .map((v) => valueToLiteral(v))
        .filter((v): v is Literal => v !== null);
      if (op && op.kind !== 'coll' && op.kind !== 'splitcoll') {
        this.constraints.push({ type: 'notin', op, vals, line });
        return;
      }
      this.ignored.push(line);
      return;
    }
    // comparison:  A op B   (op at top level)
    m = /^(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$/.exec(line);
    if (m) {
      const lhs = m[1];
      const op = m[2];
      const rhs = m[3];
      // presence idioms first
      const lo = this.resolveOperand(lhs);
      const ro = this.resolveOperand(rhs);
      for (const [side, other] of [[lhs, rhs], [rhs, lhs]] as [string, string][]) {
        const getArgs = parseCallArgs(side.trim(), 'object.get');
        if (getArgs && getArgs.length >= 3
          && getArgs[2].trim() === `"${ABSENT}"`
          && eqLiteral(this.literalOf(other), { t: 'str', v: ABSENT })) {
          const keyLit = this.literalOf(getArgs[1]);
          const base = keyLit && keyLit.t === 'str'
            ? this.objectKeyOf(getArgs[0]) : null;
          if (base !== null && keyLit && keyLit.t === 'str') {
            this.constraints.push({
              type: 'present',
              key: this.joinKey(base, keyLit.v),
              isPresent: op === '!=',
            });
            return;
          }
        }
      }
      if (lo && ro && lo.kind !== 'coll' && lo.kind !== 'splitcoll'
        && ro.kind !== 'coll' && ro.kind !== 'splitcoll') {
        this.constraints.push({ type: 'cmp', lo, op, ro, line });
      } else {
        this.ignored.push(line);
      }
      return;
    }
    // anything else: unexpanded calls, every-blocks, etc.
    this.ignored.push(line);
  }
}


// ------------------------------------------------------------ z3 encoding ----
type OperandExpr =
  | { readonly kind: 'defaulted'; readonly op: Extract<Operand, { kind: 'defaulted' }> }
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
  /**
   * Formulas that must not by themselves make an alternative "modelled"
   * (logical-id guard atoms): asserting one alone would manufacture SAT
   * without modelling the rule's decisive condition.
   */
  weakFormulas = 0;
  private readonly weakFormulaIdx = new Set<number>();

  /** Mark formulas added since `before` as weak (see weakFormulas). */
  private markWeak(before: number): void {
    for (let i = before; i < this.formulas.length; i++) this.weakFormulaIdx.add(i);
    this.weakFormulas = this.weakFormulaIdx.size;
  }

  /**
   * Formulas excluding weak atoms. Cross-rule checking must use these:
   * a weak atom (resource type, iteration existence, logical-id,
   * binding-presence) inside Fire(A) makes not-Fire(A) trivially
   * satisfiable by falsifying the weak atom, which would dissolve
   * genuine SUBSUMES pairs.
   */
  nonWeakFormulas(): BoolExpr[] {
    return this.formulas.filter((_, i) => !this.weakFormulaIdx.has(i));
  }
  private alt: Alternative | null = null;
  private readonly trimAsserted = new Set<string>();
  private readonly lengthLinked = new Set<string>();

  /** Formulas that count toward the modelled criterion, plus by-construction proofs. */
  get modelledCount(): number {
    return this.formulas.length - this.weakFormulas + this.byConstruction;
  }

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

  /** Assert a property-presence fact (arithmetic retry path). */
  assertPresent(key: string): void {
    this.checkPropertyExists(key);
    this.solver.add(this.pvar(key).eq(Z3!.Bool.val(true)));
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
    } else if (op.kind === 'lower' || op.kind === 'upper' || op.kind === 'trim'
      || op.kind === 'substr' || op.kind === 'replace') {
      this.collectOperand(op.source);
    } else if (op.kind === 'strcat') {
      for (const part of op.parts) this.collectOperand(part);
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
    if (op.kind === 'lower' || op.kind === 'upper' || op.kind === 'trim'
      || op.kind === 'substr' || op.kind === 'replace') {
      return this.valueKeyOf(op.source);
    }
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
    if (op.kind === 'defaulted') return this.svar(op.key) as unknown as SeqExpr;
    if (op.kind === 'object') return this.svar(`object:${op.key}`) as unknown as SeqExpr;
    if (op.kind === 'free') return this.svar(`free:${op.key}`) as unknown as SeqExpr;
    if (op.kind === 'split') {
      this.ensureDef(op.defId);
      const st = this.defState.get(op.defId);
      return st ? st.segments[op.index] ?? null : null;
    }
    if (op.kind === 'lower' || op.kind === 'upper') {
      const s = this.strExprOf(op.source);
      return s === null ? null : this.caseExpr(s, op.kind);
    }
    if (op.kind === 'strcat') {
      let out: SeqExpr | null = null;
      for (const part of op.parts) {
        let pe: SeqExpr | null;
        if (part.kind === 'num' || part.kind === 'free') {
          const iv = part.kind === 'num' ? this.ivar(part.key) : this.ivar(`free:${part.key}`);
          pe = Z3!.String.fromInt(iv) as unknown as SeqExpr;
        } else {
          pe = this.strExprOf(part);
        }
        if (pe === null) return null;
        out = out === null ? pe : out.concat(pe) as SeqExpr;
      }
      return out ?? (Z3!.String.val('') as unknown as SeqExpr);
    }
    if (op.kind === 'trim') {
      const src = this.strExprOf(op.source);
      if (src === null) return null;
      const id = this.alt ? this.alt.operandId(op) : `trim:${op.fn}:${op.arg}`;
      const out = this.svar(`trim:${id}`) as unknown as SeqExpr;
      if (!this.trimAsserted.has(id)) {
        this.trimAsserted.add(id);
        if (op.fn === 'prefix') {
          // Exact when the prefix is present; the no-prefix branch is
          // widened to any source equal to the output (over-approximation).
          this.solver.add(Z3!.Or(
            src.eq(out),
            src.eq((Z3!.String.val(op.arg) as unknown as SeqExpr).concat(out)),
          ));
        } else if (op.fn === 'suffix') {
          this.solver.add(Z3!.Or(
            src.eq(out),
            src.eq(out.concat(Z3!.String.val(op.arg) as unknown as SeqExpr)),
          ));
        } else {
          const ws = this.buildRe({
            k: 'star',
            inner: { k: 'class', ranges: [[' ', ' '], ['\t', '\t'], ['\n', '\n'], ['\r', '\r']], negated: false },
          });
          // Decomposition: source = ws1 + out + ws2 with out space-free
          // at both ends (or empty). Encoded with fresh witnesses.
          const ws1 = this.svar(`trimws1:${id}`) as unknown as SeqExpr;
          const ws2 = this.svar(`trimws2:${id}`) as unknown as SeqExpr;
          this.solver.add(Z3!.InRe(ws1, ws));
          this.solver.add(Z3!.InRe(ws2, ws));
          this.solver.add(src.eq(ws1.concat(out).concat(ws2)));
        }
      }
      return out;
    }
    if (op.kind === 'substr') {
      const src = this.strExprOf(op.source);
      if (src === null || op.start < 0 || op.len < 0) return null;
      return src.extract(op.start, op.len) as SeqExpr;
    }
    if (op.kind === 'replace') {
      const src = this.strExprOf(op.source);
      return src === null ? null : src.replaceAll(op.from, op.to) as SeqExpr;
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
  private caseExpr(s: SeqExpr, fn: 'lower' | 'upper'): SeqExpr {
    let e = s;
    for (let c = 65; c <= 90; c++) {
      e = fn === 'lower'
        ? e.replaceAll(String.fromCharCode(c), String.fromCharCode(c + 32)) as SeqExpr
        : e.replaceAll(String.fromCharCode(c + 32), String.fromCharCode(c)) as SeqExpr;
    }
    const note = `${fn}() modelled as ASCII case folding (non-ASCII case mappings treated as identity: over-approximation)`;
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
      const first = raw.slice('Properties.'.length).split('.')[0].split('[')[0];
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

  /** Case-insensitive literal regex AST (ASCII letters fold both ways). */
  private ciLiteralRe(lit: string): ReAst {
    const parts: ReAst[] = [];
    for (const ch of lit) {
      if (/[a-zA-Z]/.test(ch)) {
        parts.push({
          k: 'class',
          ranges: [[ch.toLowerCase(), ch.toLowerCase()], [ch.toUpperCase(), ch.toUpperCase()]],
          negated: false,
        });
      } else {
        parts.push({ k: 'char', c: ch });
      }
    }
    return { k: 'concat', parts };
  }

  private addStrPred(c: Extract<Constraint, { type: 'strpred' } | { type: 'regex' }>): void {
    // lower()/upper() with a literal argument: case-insensitive regex.
    if (c.type === 'strpred' && typeof c.arg === 'string'
      && (c.op.kind === 'lower' || c.op.kind === 'upper')
      && isAscii(c.arg)) {
      const src = this.strExprOf(c.op.source);
      if (src !== null) {
        const vk = this.valueKeyOf(c.op.source);
        if (vk !== null) {
          this.checkPropertyExists(vk);
          this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
        }
        let re = this.buildRe(this.ciLiteralRe(c.arg));
        const anyStar = this.allCharRe().star();
        if (c.fn !== 'startswith') re = anyStar.concat(re);
        if (c.fn !== 'endswith') re = re.concat(anyStar);
        const pred = Z3!.InRe(src, re);
        this.solver.add(c.negated ? Z3!.Not(pred) : pred);
        return;
      }
    }
    if (c.op.kind === 'defaulted') {
      const formula = (s: SeqExpr): BoolExpr | null => this.strPredFormula(c, s);
      const f = this.defaultedFormula(c.op, formula);
      if (f !== null) {
        this.solver.add(f);
        return;
      }
    }
    const s = this.strExprOf(c.op);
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
      // No enum premise here, by design (see the header note): string-shape
      // conditions judge values outside the schema enum.
      this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
    }
    const pred = this.strPredFormula(c, s);
    if (pred === null) {
      this.reasons.push(`string predicate not modelled: ${c.line}`);
      return;
    }
    this.solver.add(pred);
  }

  private strPredFormula(
    c: Extract<Constraint, { type: 'strpred' } | { type: 'regex' }>,
    s: SeqExpr,
  ): BoolExpr | null {
    let pred: BoolExpr;
    if (c.type === 'strpred') {
      if (typeof c.arg === 'string') {
        const arg = Z3!.String.val(c.arg);
        pred = c.fn === 'contains' ? s.contains(c.arg)
          : c.fn === 'startswith' ? arg.prefixOf(s)
            : arg.suffixOf(s);
      } else {
        const argExpr = this.strExprOf(c.arg);
        if (argExpr === null) return null;
        const argVk = this.valueKeyOf(c.arg);
        if (argVk !== null) {
          this.checkPropertyExists(argVk);
          this.solver.add(this.pvar(argVk).eq(Z3!.Bool.val(true)));
        }
        pred = c.fn === 'contains' ? s.contains(argExpr as never)
          : c.fn === 'startswith' ? argExpr.prefixOf(s)
            : argExpr.suffixOf(s);
      }
    } else {
      // regex.match is an unanchored search: pad the side(s) without an
      // anchor with (any char)* to reproduce the search semantics.
      let re = this.buildRe(c.parsed.ast);
      const anyStar = this.allCharRe().star();
      if (!c.parsed.anchoredStart) re = anyStar.concat(re);
      if (!c.parsed.anchoredEnd) re = re.concat(anyStar);
      pred = Z3!.InRe(s, re);
    }
    return c.negated ? Z3!.Not(pred) : pred;
  }

  /**
   * object.get with a default: (present and value satisfies f) or
   * (absent and default satisfies f). An unknown default
   * (_pf_default ledger value) is a fresh variable of the same domain,
   * which keeps the absent branch satisfiable exactly when some
   * default could satisfy f — an over-approximation that never
   * contradicts an absence fact the way asserting presence would.
   */
  private defaultedFormula(
    op: Extract<Operand, { kind: 'defaulted' }>,
    f: (s: SeqExpr) => BoolExpr | null,
  ): BoolExpr | null {
    const present = this.pvar(op.key);
    const value = this.svar(op.key) as unknown as SeqExpr;
    const valueF = f(value);
    if (valueF === null) return null;
    let defaultExpr: SeqExpr;
    if (op.dflt !== null && op.dflt.t === 'str') {
      defaultExpr = Z3!.String.val(op.dflt.v) as unknown as SeqExpr;
    } else if (op.dflt !== null) {
      return null; // non-string default in a string context
    } else {
      defaultExpr = this.svar(`default:${op.key}`) as unknown as SeqExpr;
    }
    const defaultF = f(defaultExpr);
    if (defaultF === null) return null;
    return Z3!.Or(Z3!.And(present, valueF), Z3!.And(Z3!.Not(present), defaultF));
  }

  private operandExpr(operand: Operand): OperandExpr {
    if (operand.kind === 'lit') {
      const lit = operand.lit;
      if (lit.t === 'str') return { kind: 'str', expr: Z3!.String.val(lit.v) };
      if (lit.t === 'bool') return { kind: 'bool', expr: Z3!.Bool.val(lit.v) };
      if (lit.t === 'int') return { kind: 'int', expr: Z3!.Int.val(lit.v) };
      return { kind: 'null', expr: null };
    }
    if (operand.kind === 'defaulted') return { kind: 'defaulted', op: operand };
    if (operand.kind === 'value') return { kind: 'str', expr: this.svar(operand.key) };
    if (operand.kind === 'object') {
      return { kind: 'str', expr: this.svar(`object:${operand.key}`) };
    }
    if (operand.kind === 'split' || operand.kind === 'lower' || operand.kind === 'upper'
      || operand.kind === 'strcat' || operand.kind === 'trim'
      || operand.kind === 'substr' || operand.kind === 'replace') {
      const e = this.strExprOf(operand);
      return e !== null
        ? { kind: 'str', expr: e as unknown as StrExpr }
        : { kind: 'null', expr: null };
    }
    if (operand.kind === 'num') {
      if (operand.key.startsWith('splitcount:')) {
        this.ensureDef(operand.key.slice('splitcount:'.length));
      }
      if (operand.key.startsWith('strlen:') && !this.lengthLinked.has(operand.key)) {
        this.lengthLinked.add(operand.key);
        const srcId = operand.key.slice('strlen:'.length);
        const src = this.alt ? this.findOperandById(srcId) : null;
        const s = src ? this.strExprOf(src) : null;
        if (s !== null) {
          this.solver.add(this.ivar(operand.key).eq(s.length()));
        }
      }
      return { kind: 'int', expr: this.ivar(operand.key) };
    }
    if (operand.kind === 'free') return { kind: 'free', key: operand.key };
    return { kind: 'null', expr: null };
  }

  /** Find an operand in the current alternative by its operandId. */
  private findOperandById(id: string): Operand | null {
    if (!this.alt) return null;
    const seen = new Set<string>();
    const visit = (op: Operand): Operand | null => {
      const oid = this.alt!.operandId(op);
      if (oid === id) return op;
      if (seen.has(oid)) return null;
      seen.add(oid);
      if (op.kind === 'lower' || op.kind === 'upper' || op.kind === 'trim'
        || op.kind === 'substr' || op.kind === 'replace') {
        return visit(op.source);
      }
      if (op.kind === 'strcat') {
        for (const part of op.parts) {
          const found = visit(part);
          if (found) return found;
        }
      }
      if (op.kind === 'split') {
        const def = this.splitDefs.get(op.defId);
        if (def) return visit(def.source);
      }
      return null;
    };
    for (const c of this.alt.constraints) {
      const ops: Operand[] = c.type === 'cmp' ? [c.lo, c.ro]
        : c.type === 'present' || c.type === 'nonempty' ? []
          : [c.op];
      for (const op of ops) {
        const found = visit(op);
        if (found) return found;
      }
      if (c.type === 'strpred' && typeof c.arg !== 'string') {
        const found = visit(c.arg);
        if (found) return found;
      }
    }
    for (const op of this.alt.bindings.values()) {
      const found = visit(op);
      if (found) return found;
    }
    return null;
  }

  add(alt: Alternative, include: (c: Constraint) => boolean = () => true): void {
    this.alt = alt;
    // Pre-pass: split decomposition needs and operand reference counts
    // (a huge negated finite set over an otherwise-unconstrained
    // operand is satisfiable by construction; asserting hundreds of
    // string disequalities makes the solver time out instead).
    const refCounts = new Map<string, number>();
    const noteRef = (op: Operand): void => {
      const id = alt.operandId(op);
      refCounts.set(id, (refCounts.get(id) ?? 0) + 1);
    };
    for (const c of alt.constraints) {
      if (!include(c)) continue;
      if (c.type === 'in' || c.type === 'notin' || c.type === 'strpred'
        || c.type === 'regex' || c.type === 'resource' || c.type === 'logicalid') {
        this.collectOperand(c.op);
        noteRef(c.op);
      } else if (c.type === 'cmp') {
        this.collectOperand(c.lo);
        this.collectOperand(c.ro);
        noteRef(c.lo);
        noteRef(c.ro);
      }
    }
    for (const c of alt.constraints) {
      if (!include(c)) continue;
      if (c.type === 'present') {
        const before = this.formulas.length;
        if (c.isPresent) this.checkPropertyExists(c.key);
        this.solver.add(this.pvar(c.key).eq(Z3!.Bool.val(c.isPresent)));
        if (c.weak) this.markWeak(before);
        continue;
      }
      if (c.type === 'nonempty') {
        // Weak: mere iteration existence must not by itself make the
        // alternative "modelled" (it would manufacture SAT and, via the
        // base-model tier, mask transform-derived contradictions).
        const before = this.formulas.length;
        const ne = this.bvar(`nonempty:${c.key}`);
        this.solver.add(ne.eq(Z3!.Bool.val(c.isNonempty)));
        const cnt = this.ivar(`count:${c.key}`);
        this.solver.add(Z3!.Or(ne, cnt.eq(Z3!.Int.val(0))));
        this.solver.add(Z3!.Or(Z3!.Not(ne), cnt.ge(Z3!.Int.val(1))));
        this.markWeak(before);
        continue;
      }
      if (c.type === 'resource') {
        // The type atom is weak (resource existence/type alone is not
        // the rule's decisive condition), but when the operand is a
        // property value, its presence is a modelled condition:
        // `resolve(name, "Properties.FunctionVersion") in _pf_lam_alias`
        // fires only when that property is written and names an alias.
        const before = this.formulas.length;
        const typeVar = this.svar(`typeof:${alt.operandId(c.op)}`);
        this.solver.add(c.isResource
          ? typeVar.eq(Z3!.String.val(c.rtype))
          : typeVar.neq(Z3!.String.val(c.rtype)));
        this.markWeak(before);
        const vk = this.valueKeyOf(c.op);
        if (vk !== null && c.isResource) {
          this.checkPropertyExists(vk);
          this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
        }
        continue;
      }
      if (c.type === 'logicalid') {
        const before = this.formulas.length;
        this.solver.add(
          this.bvar(`logicalid:${alt.operandId(c.op)}`)
            .eq(Z3!.Bool.val(c.isLogicalId)),
        );
        this.markWeak(before);
        continue;
      }
      if (c.type === 'in' || c.type === 'notin') {
        this.addMembership(c, refCounts.get(alt.operandId(c.op)) ?? 0);
        continue;
      }
      if (c.type === 'strpred' || c.type === 'regex') {
        this.addStrPred(c);
        continue;
      }
      this.addCmp(c.lo, c.op, c.ro, c.line);
    }
  }

  private addMembership(
    c: Extract<Constraint, { type: 'in' | 'notin' }>,
    refCount: number,
  ): void {
    const strs = c.vals.filter((v) => v.t === 'str').map((v) => (v as { v: string }).v);
    const ints = c.vals.filter((v) => v.t === 'int').map((v) => (v as { v: number }).v);
    const bools = c.vals.filter((v) => v.t === 'bool').map((v) => (v as { v: boolean }).v);
    // Huge negated set over an otherwise-unconstrained operand:
    // satisfiable by construction (finite complement is non-empty).
    if (c.type === 'notin' && c.vals.length > 64 && refCount <= 1
      && c.op.kind !== 'defaulted') {
      const vk = this.valueKeyOf(c.op);
      if (vk !== null) {
        this.checkPropertyExists(vk);
        this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
      }
      this.byConstruction += 1;
      this.reasons.push(
        `negated membership in a ${c.vals.length}-element finite set over an `
        + 'otherwise-unconstrained operand: satisfiable by construction',
      );
      return;
    }
    if (c.op.kind === 'defaulted' && strs.length) {
      const f = this.defaultedFormula(c.op, (s) => {
        const eqs = strs.map((v) => s.eq(Z3!.String.val(v)));
        return c.type === 'in'
          ? Z3!.Or(...eqs)
          : Z3!.And(...strs.map((v) => s.neq(Z3!.String.val(v))));
      });
      if (f !== null) {
        this.solver.add(f);
        return;
      }
    }
    // lower()/upper() membership: case-insensitive regex (see addStrPred).
    if ((c.op.kind === 'lower' || c.op.kind === 'upper') && strs.length
      && strs.every((v) => isAscii(v))) {
      const src = this.strExprOf(c.op.source);
      if (src !== null) {
        const vk = this.valueKeyOf(c.op.source);
        if (vk !== null) {
          this.checkPropertyExists(vk);
          this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
        }
        const re = strs
          .map((v) => this.buildRe(this.ciLiteralRe(v)))
          .reduce((a, b) => a.union(b));
        const pred = Z3!.InRe(src, re);
        this.solver.add(c.type === 'in' ? pred : Z3!.Not(pred));
        return;
      }
    }
    const oe = this.operandExpr(c.op);
    if (oe.kind === 'str' && strs.length) {
      const vk = this.valueKeyOf(c.op);
      if (vk !== null) {
        this.checkPropertyExists(vk);
        this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
      }
      if (c.op.kind === 'value') this.noteEnumOutside(c.op.key, strs);
      if (c.type === 'in') {
        const eqs = strs.map((v) => oe.expr.eq(Z3!.String.val(v)));
        if (eqs.length) this.solver.add(Z3!.Or(...eqs));
      } else {
        for (const v of strs) this.solver.add(oe.expr.neq(Z3!.String.val(v)));
      }
      return;
    }
    if (ints.length && (oe.kind === 'int' || oe.kind === 'free'
      || c.op.kind === 'value' || c.op.kind === 'defaulted')) {
      const key = c.op.kind === 'value' || c.op.kind === 'defaulted'
        ? `numof:${c.op.key}`
        : oe.kind === 'int' ? null : `free:${(oe as { key: string }).key}`;
      const iv = oe.kind === 'int' ? oe.expr : this.ivar(key!);
      const vk = this.valueKeyOf(c.op);
      if (vk !== null) {
        this.checkPropertyExists(vk);
        this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
      }
      if (c.type === 'in') {
        this.solver.add(Z3!.Or(...ints.map((v) => iv.eq(Z3!.Int.val(v)))));
      } else {
        for (const v of ints) this.solver.add(iv.neq(Z3!.Int.val(v)));
      }
      return;
    }
    if (bools.length && (c.op.kind === 'value' || c.op.kind === 'free')) {
      const bv = this.bvar(c.op.kind === 'value' ? c.op.key : `free:${c.op.key}`);
      const vk = this.valueKeyOf(c.op);
      if (vk !== null) this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
      if (c.type === 'in') {
        this.solver.add(Z3!.Or(...bools.map((v) => bv.eq(Z3!.Bool.val(v)))));
      } else {
        for (const v of bools) this.solver.add(bv.neq(Z3!.Bool.val(v)));
      }
      return;
    }
    if (oe.kind === 'free' && c.type === 'notin') {
      // An unbound operand is an otherwise-unconstrained string, and the
      // complement of a finite literal set is always non-empty, so a
      // negated membership over it is satisfiable by construction and
      // interacts with no other modelled constraint. Nothing is asserted;
      // the constraint still counts, so the alternative is not UNKNOWN.
      this.byConstruction += 1;
      this.reasons.push(`negated membership on unbound operand ${JSON.stringify(c.op)}: satisfiable by construction (finite set complement)`);
      return;
    }
    this.reasons.push(`membership on non-string operand ignored: ${JSON.stringify(c.op)}`);
  }

  private addCmp(lo: Operand, op: string, ro: Operand, line: string): void {
    const f = this.cmpFormula(lo, op, ro, line);
    if (f !== null) this.solver.add(f);
  }

  private cmpFormula(lo: Operand, op: string, ro: Operand, line: string): BoolExpr | null {
    // presence via != null / == null on a value/object operand
    for (const [side, other] of [[lo, ro], [ro, lo]] as [Operand, Operand][]) {
      if (other.kind === 'lit' && other.lit.t === 'null') {
        if (side.kind === 'value' || side.kind === 'defaulted') {
          // object.get with a null default is the 'value' form; a
          // defaulted operand equals null only when absent with a null
          // default or present-null, which presence alone cannot decide.
          if (side.kind === 'value') {
            return this.pvar(side.key).eq(Z3!.Bool.val(op === '!='));
          }
          return null;
        }
        if (side.kind === 'object' && side.key.includes('|')) {
          return this.pvar(side.key).eq(Z3!.Bool.val(op === '!='));
        }
      }
    }
    // defaulted operand: present-value branch or absent-default branch
    for (const [side, other, flipped] of [
      [lo, ro, false], [ro, lo, true],
    ] as [Operand, Operand, boolean][]) {
      if (side.kind !== 'defaulted') continue;
      const otherLit = other.kind === 'lit' ? other.lit : null;
      const domain = otherLit ? otherLit.t
        : side.dflt ? side.dflt.t : 'str';
      if (domain === 'str') {
        const otherExpr = this.strExprOf(other);
        if (otherExpr === null) return null;
        const ovk = this.valueKeyOf(other);
        if (ovk !== null) {
          this.checkPropertyExists(ovk);
          this.solver.add(this.pvar(ovk).eq(Z3!.Bool.val(true)));
        }
        return this.defaultedFormula(side, (s) => {
          const [a, b] = flipped ? [otherExpr, s] : [s, otherExpr];
          return this.stringCmpFormula(a, op, b);
        });
      }
      if (domain === 'int' || domain === 'bool') {
        const present = this.pvar(side.key);
        const valueVar = domain === 'int'
          ? this.ivar(`numof:${side.key}`) : this.bvar(side.key);
        const defaultVar = side.dflt !== null
          ? (domain === 'int'
            ? Z3!.Int.val(side.dflt.v as number) : Z3!.Bool.val(side.dflt.v as boolean))
          : (domain === 'int'
            ? this.ivar(`default:${side.key}`) : this.bvar(`default:${side.key}`));
        const otherExpr = other.kind === 'lit'
          ? (domain === 'int'
            ? Z3!.Int.val(other.lit.v as number) : Z3!.Bool.val(other.lit.v as boolean))
          : null;
        if (otherExpr === null) return null;
        const cmp = (a: ArithExpr | BoolExpr, b: ArithExpr | BoolExpr): BoolExpr | null => {
          if (op === '==') return a.eq(b as never);
          if (op === '!=') return a.neq(b as never);
          if (domain !== 'int') return null;
          const ai = a as ArithExpr;
          const bi = b as ArithExpr;
          if (op === '<') return ai.lt(bi);
          if (op === '<=') return ai.le(bi);
          if (op === '>') return ai.gt(bi);
          if (op === '>=') return ai.ge(bi);
          return null;
        };
        const valueF = flipped ? cmp(otherExpr, valueVar) : cmp(valueVar, otherExpr);
        const defaultF = flipped ? cmp(otherExpr, defaultVar) : cmp(defaultVar, otherExpr);
        if (valueF === null || defaultF === null) return null;
        return Z3!.Or(
          Z3!.And(present, valueF),
          Z3!.And(Z3!.Not(present), defaultF),
        );
      }
      return null;
    }
    // lower()/upper() against a string literal: case-insensitive regex
    for (const [side, other] of [[lo, ro], [ro, lo]] as [Operand, Operand][]) {
      if ((side.kind === 'lower' || side.kind === 'upper')
        && other.kind === 'lit' && other.lit.t === 'str' && isAscii(other.lit.v)
        && (op === '==' || op === '!=')) {
        const src = this.strExprOf(side.source);
        if (src === null) return null;
        const vk = this.valueKeyOf(side.source);
        if (vk !== null) {
          this.checkPropertyExists(vk);
          this.solver.add(this.pvar(vk).eq(Z3!.Bool.val(true)));
        }
        const pred = Z3!.InRe(src, this.buildRe(this.ciLiteralRe(other.lit.v)));
        return op === '==' ? pred : Z3!.Not(pred);
      }
    }
    let loE = this.operandExpr(lo);
    let roE = this.operandExpr(ro);
    // Value operand against a numeric/boolean literal: the numeric or
    // boolean reading of the same property (presence asserted).
    for (const [side, sideE, otherE, isLo] of [
      [lo, loE, roE, true], [ro, roE, loE, false],
    ] as [Operand, OperandExpr, OperandExpr, boolean][]) {
      if (side.kind === 'value' && sideE.kind === 'str'
        && (otherE.kind === 'int' || otherE.kind === 'bool')) {
        this.checkPropertyExists(side.key);
        this.solver.add(this.pvar(side.key).eq(Z3!.Bool.val(true)));
        const coerced: OperandExpr = otherE.kind === 'int'
          ? { kind: 'int', expr: this.ivar(`numof:${side.key}`) }
          : { kind: 'bool', expr: this.bvar(side.key) };
        if (isLo) loE = coerced;
        else roE = coerced;
      }
    }
    // Free operands become int vars, except against a string operand,
    // where the free value is being used as a string in this comparison
    // (either coercion is an over-approximation of the unbound value).
    if (loE.kind === 'free') {
      loE = roE.kind === 'str'
        ? { kind: 'str', expr: this.svar(`free:${loE.key}`) }
        : roE.kind === 'bool'
          ? { kind: 'bool', expr: this.bvar(`free:${loE.key}`) }
          : { kind: 'int', expr: this.ivar(`free:${loE.key}`) };
    }
    if (roE.kind === 'free') {
      roE = loE.kind === 'str'
        ? { kind: 'str', expr: this.svar(`free:${roE.key}`) }
        : loE.kind === 'bool'
          ? { kind: 'bool', expr: this.bvar(`free:${roE.key}`) }
          : { kind: 'int', expr: this.ivar(`free:${roE.key}`) };
    }
    const loVk = this.valueKeyOf(lo);
    const roVk = this.valueKeyOf(ro);
    if (loE.kind === 'str' && loVk !== null) this.checkPropertyExists(loVk);
    if (roE.kind === 'str' && roVk !== null) this.checkPropertyExists(roVk);
    if (loE.kind === 'str' && roE.kind === 'str') {
      if (loVk !== null) this.solver.add(this.pvar(loVk).eq(Z3!.Bool.val(true)));
      if (roVk !== null) this.solver.add(this.pvar(roVk).eq(Z3!.Bool.val(true)));
      if (lo.kind === 'value' && ro.kind === 'lit' && ro.lit.t === 'str') {
        this.noteEnumOutside(lo.key, [ro.lit.v]);
      }
      if (ro.kind === 'value' && lo.kind === 'lit' && lo.lit.t === 'str') {
        this.noteEnumOutside(ro.key, [lo.lit.v]);
      }
      return this.stringCmpFormula(
        loE.expr as unknown as SeqExpr, op, roE.expr as unknown as SeqExpr,
      );
    }
    if (loE.kind === 'bool' && roE.kind === 'bool') {
      if (op === '==') return loE.expr.eq(roE.expr);
      if (op === '!=') return loE.expr.neq(roE.expr);
      return null;
    }
    if (loE.kind === 'bool' || roE.kind === 'bool') {
      // bool-valued key: use bool var keyed by the value operand
      const key = this.valueKeyOf(lo) ?? this.valueKeyOf(ro);
      if (key === null) return null;
      const bv = this.bvar(key);
      const lit = loE.kind === 'bool' ? loE.expr : roE.kind === 'bool' ? roE.expr : null;
      if (lit === null) return null;
      this.solver.add(this.pvar(key).eq(Z3!.Bool.val(true)));
      if (op === '==') return bv.eq(lit);
      if (op === '!=') return bv.neq(lit);
      return null;
    }
    if (loE.kind === 'int' && roE.kind === 'int') {
      const le = loE.expr;
      const reExpr = roE.expr;
      if (op === '==') return le.eq(reExpr);
      if (op === '!=') return le.neq(reExpr);
      if (op === '<') return le.lt(reExpr);
      if (op === '<=') return le.le(reExpr);
      if (op === '>') return le.gt(reExpr);
      if (op === '>=') return le.ge(reExpr);
      return null;
    }
    this.reasons.push(`comparison not modelled: ${line}`);
    return null;
  }

  private stringCmpFormula(a: SeqExpr, op: string, b: SeqExpr): BoolExpr | null {
    // Z3 string ordering is lexicographic by code point; Rego compares
    // strings byte-wise, and UTF-8 byte order equals code point order.
    if (op === '==') return a.eq(b);
    if (op === '!=') return a.neq(b);
    if (op === '<') return a.lt(b);
    if (op === '<=') return a.le(b);
    if (op === '>') return Z3!.Not(a.le(b));
    if (op === '>=') return Z3!.Not(a.lt(b));
    return null;
  }
}


// Arithmetic lines: parse `A < B + 30`, `abs(a - b) > 1` style where
// operands are idents bound to numeric descriptors. Handled by a second
// pass in extractAlternative: lines whose comparison sides are not
// atomic are retried with this parser. Numeric operands are abstracted
// as integers, which is exact for order/equality against integer
// literals and for +,-,abs,min,max — but NOT for multiplication,
// modulo, division or floor/ceil: Rego numbers are floats, so
// `mc != floor(mc)` (a fractional check) or `v % 1 != 0` would become
// false UNSAT under the integer abstraction (pf-glue-job-max-capacity-
// fractional was exactly that false DEAD). Those lines stay ignored.
const TOKEN_RE = /"(?:[^"\\]|\\.)*"|`[^`]*`|\d+|[A-Za-z_][\w.\[\]]*|[+\-*%(),]/g;

interface LinVal {
  expr: ArithExpr;
  constVal: number | null;
}

function linearExpr(expr: string, alt: Alternative, model: Z3Model): ArithExpr | null {
  const tokens = expr.match(TOKEN_RE) ?? [];
  if (tokens.join('').replace(/ /g, '') !== expr.replace(/ /g, '')) return null;
  let pos = 0;

  const peek = (): string | null => (pos < tokens.length ? tokens[pos] : null);

  function parseExpr(): LinVal | null {
    let v = parseTerm();
    if (v === null) return null;
    while (peek() === '+' || peek() === '-') {
      const oper = tokens[pos];
      pos += 1;
      const w = parseTerm();
      if (w === null) return null;
      v = {
        expr: oper === '+' ? v.expr.add(w.expr) : v.expr.sub(w.expr),
        constVal: v.constVal !== null && w.constVal !== null
          ? (oper === '+' ? v.constVal + w.constVal : v.constVal - w.constVal)
          : null,
      };
    }
    return v;
  }

  function parseTerm(): LinVal | null {
    const v = parseFactor();
    if (v === null) return null;
    if (peek() === '*' || peek() === '%') return null; // see header note
    return v;
  }

  function parseFactor(): LinVal | null {
    const t = peek();
    if (t === null) return null;
    if (t === '-') {
      pos += 1;
      const v = parseFactor();
      return v === null ? null : {
        expr: v.expr.neg(),
        constVal: v.constVal !== null ? -v.constVal : null,
      };
    }
    if (t === '(') {
      pos += 1;
      const v = parseExpr();
      if (peek() === ')') pos += 1;
      else return null;
      return v;
    }
    pos += 1;
    if (/^\d+$/.test(t)) {
      const n = parseInt(t, 10);
      return { expr: Z3!.Int.val(n), constVal: n };
    }
    // Function calls: abs/floor/ceil/min/max/count/_pf_tonum/to_number
    if (peek() === '(' && /^(abs|min|max|count|_pf_tonum|to_number)$/.test(t)) {
      pos += 1; // consume '('
      if (t === 'count' || t === '_pf_tonum' || t === 'to_number') {
        // Reconstruct the argument text from tokens up to the matching ')'.
        let depth = 1;
        const argTokens: string[] = [];
        while (pos < tokens.length && depth > 0) {
          const tok = tokens[pos];
          pos += 1;
          if (tok === '(') depth += 1;
          else if (tok === ')') {
            depth -= 1;
            if (depth === 0) break;
          }
          argTokens.push(tok);
        }
        if (depth !== 0) return null;
        const argText = argTokens.join(' ');
        const op = alt.resolveOperand(`${t}(${argText})`);
        if (op === null) return null;
        if (op.kind === 'num') return { expr: model.ivar(op.key), constVal: null };
        if (op.kind === 'free') return { expr: model.ivar(op.key), constVal: null };
        return null;
      }
      const a = parseExpr();
      if (a === null) return null;
      if (t === 'min' || t === 'max') {
        if (peek() !== ',') return null;
        pos += 1;
        const b = parseExpr();
        if (b === null || peek() !== ')') return null;
        pos += 1;
        const cond = t === 'min' ? a.expr.le(b.expr) : a.expr.ge(b.expr);
        return {
          expr: Z3!.If(cond, a.expr, b.expr) as ArithExpr,
          constVal: a.constVal !== null && b.constVal !== null
            ? (t === 'min' ? Math.min(a.constVal, b.constVal)
              : Math.max(a.constVal, b.constVal))
            : null,
        };
      }
      if (peek() !== ')') return null;
      pos += 1;
      // abs (floor/ceil are deliberately not modelled: see header note)
      return {
        expr: Z3!.If(a.expr.ge(Z3!.Int.val(0)), a.expr, a.expr.neg()) as ArithExpr,
        constVal: a.constVal !== null ? Math.abs(a.constVal) : null,
      };
    }
    const op = alt.resolveOperand(t);
    if (op === null) return { expr: model.ivar(`free:${t}`), constVal: null };
    if (op.kind === 'num') return { expr: model.ivar(op.key), constVal: null };
    if (op.kind === 'value') {
      model.assertPresent(op.key);
      return { expr: model.ivar(`numof:${op.key}`), constVal: null };
    }
    if (op.kind === 'defaulted') {
      return { expr: model.ivar(`numof:${op.key}`), constVal: null };
    }
    if (op.kind === 'lit' && op.lit.t === 'int') {
      return { expr: Z3!.Int.val(op.lit.v), constVal: op.lit.v };
    }
    return { expr: model.ivar(`free:${alt.operandId(op)}`), constVal: null };
  }

  const v = parseExpr();
  if (pos !== tokens.length || v === null) return null;
  return v.expr;
}

/** All operand ids in an operand tree, including split-def sources. */
function operandIdsDeep(alt: Alternative, op: Operand, into: Set<string>): void {
  into.add(alt.operandId(op));
  if (op.kind === 'lower' || op.kind === 'upper' || op.kind === 'trim'
    || op.kind === 'substr' || op.kind === 'replace') {
    operandIdsDeep(alt, op.source, into);
  }
  if (op.kind === 'strcat') {
    for (const part of op.parts) operandIdsDeep(alt, part, into);
  }
  if (op.kind === 'split') {
    const def = alt.splitDefs.get(op.defId);
    if (def) operandIdsDeep(alt, def.source, into);
  }
}

function opHasRiskyLower(alt: Alternative, op: Operand, directNonAscii: Set<string>): boolean {
  if (op.kind === 'lower' || op.kind === 'upper') {
    return directNonAscii.has(alt.operandId(op.source))
      || opHasRiskyLower(alt, op.source, directNonAscii);
  }
  if (op.kind === 'trim' || op.kind === 'substr' || op.kind === 'replace') {
    return opHasRiskyLower(alt, op.source, directNonAscii);
  }
  if (op.kind === 'strcat') {
    return op.parts.some((part) => opHasRiskyLower(alt, part, directNonAscii));
  }
  if (op.kind === 'split') {
    const def = alt.splitDefs.get(op.defId);
    return def ? opHasRiskyLower(alt, def.source, directNonAscii) : false;
  }
  return false;
}

/**
 * lower()/upper() are modelled as ASCII case folding (see Z3Model.caseExpr). That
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
    if (op.kind === 'lower' || op.kind === 'upper') return;
    if (lits.some((l) => l !== null && !isAscii(l))) operandIdsDeep(alt, op, direct);
  };
  for (const c of alt.constraints) {
    if (c.type === 'cmp') {
      note(c.lo, [c.ro.kind === 'lit' && c.ro.lit.t === 'str' ? (c.ro.lit.v as string) : null]);
      note(c.ro, [c.lo.kind === 'lit' && c.lo.lit.t === 'str' ? (c.lo.lit.v as string) : null]);
    } else if (c.type === 'in' || c.type === 'notin') {
      note(c.op, c.vals.map((v) => (v.t === 'str' ? (v.v as string) : null)));
    } else if (c.type === 'strpred') {
      note(c.op, [typeof c.arg === 'string' ? c.arg : null]);
    } else if (c.type === 'regex') {
      note(c.op, [c.pattern]);
    }
  }
  if (direct.size === 0) return;
  const kept: Constraint[] = [];
  let dropped = 0;
  for (const c of alt.constraints) {
    const ops: Operand[] = c.type === 'cmp' ? [c.lo, c.ro]
      : c.type === 'present' || c.type === 'nonempty' ? [] : [c.op];
    if (ops.some((o) => opHasRiskyLower(alt, o, direct))) {
      dropped += 1;
      if (c.type !== 'present' && c.type !== 'nonempty') alt.ignored.push(c.line);
    } else {
      kept.push(c);
    }
  }
  if (dropped > 0) {
    alt.constraints.splice(0, alt.constraints.length, ...kept);
    alt.notes.push(`lower()/upper() not modelled in ${dropped} constraint(s): the case-folded source is also `
      + 'constrained by a non-ASCII literal, where the ASCII case-folding model could interact unsoundly');
  }
}

/** Does this operand involve a string transformation the solver may choke on? */
function operandHasTransform(op: Operand): boolean {
  if (op.kind === 'split' || op.kind === 'lower' || op.kind === 'upper'
    || op.kind === 'strcat' || op.kind === 'trim' || op.kind === 'substr'
    || op.kind === 'replace') return true;
  if (op.kind === 'num' && op.key.startsWith('splitcount:')) return true;
  return false;
}

function isTransformDerived(c: Constraint): boolean {
  if (c.type === 'cmp') return operandHasTransform(c.lo) || operandHasTransform(c.ro);
  if (c.type === 'present' || c.type === 'nonempty'
    || c.type === 'resource' || c.type === 'logicalid') return false;
  if (c.type === 'strpred' && typeof c.arg !== 'string') {
    return operandHasTransform(c.op) || operandHasTransform(c.arg);
  }
  return operandHasTransform(c.op);
}

export function extractAlternative(
  body: string[],
  schemas: Map<string, TypeSchema>,
  setConsts: Map<string, Literal['v'][]> = new Map(),
  keyFn: (key: string) => string = (k) => k,
  ctx?: ScanContext,
): {
  alt: Alternative;
  model: Z3Model;
  buildBaseModel: () => Z3Model;
  buildFallbackModel: () => Z3Model;
  baseCount: number;
  ignored: string[];
} {
  const alt = new Alternative(setConsts, ctx);
  const deferred: string[] = [];
  for (const line of body) {
    const before = alt.ignored.length;
    alt.parseLine(line);
    if (alt.ignored.length > before) deferred.push(line);
  }
  dropRiskyLower(alt);
  alt.finalize();
  // Identical constraints (the same comprehension unfolded by two
  // witnesses) only slow the string solver; assert each once.
  const seenConstraints = new Set<string>();
  const deduped = alt.constraints.filter((c) => {
    const { line: _line, ...rest } = c as Constraint & { line?: string };
    const key = JSON.stringify(rest);
    if (seenConstraints.has(key)) return false;
    seenConstraints.add(key);
    return true;
  });
  alt.constraints.splice(0, alt.constraints.length, ...deduped);
  const varTypes = varTypesOf(body);
  for (const [v, t] of alt.resourceTypes) {
    if (!varTypes.has(v)) varTypes.set(v, t);
  }
  const model = new Z3Model(schemas, varTypes, keyFn, alt.splitDefs);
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
  // Built lazily: Z3 formulas accumulate in the process context, and
  // building three models per alternative tripled memory on
  // expansion-heavy services (stepfunctions OOMed the WASM heap).
  const buildBaseModel = (): Z3Model => {
    const m = new Z3Model(schemas, varTypes, keyFn, alt.splitDefs);
    m.add(alt, (c) => !isTransformDerived(c));
    return m;
  };
  const baseCount = alt.constraints.filter((c) => !isTransformDerived(c)).length;
  // The fallback model additionally drops regex/string-predicate
  // constraints: some regex + negated-suffix combinations make the
  // string solver return unknown (incomplete nseq theory) even though
  // the remaining constraints decide the verdict. Consulting it only
  // after an unknown is sound in both directions, exactly like the
  // base tier: subset SAT is the usual over-approximation, subset
  // UNSAT implies full UNSAT. Without it, modelling more conditions
  // could regress a previously-SAT rule to UNKNOWN.
  const buildFallbackModel = (): Z3Model => {
    const m = new Z3Model(schemas, varTypes, keyFn, alt.splitDefs);
    m.add(
      alt,
      (c) => !isTransformDerived(c) && c.type !== 'regex' && c.type !== 'strpred',
    );
    return m;
  };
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
  return { alt, model, buildBaseModel, buildFallbackModel, baseCount, ignored: stillIgnored };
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
  const parsed = parseRego(rego);
  const { blocks, setConsts } = parsed;
  // Rules may depend on _lib helpers (loaded ahead of every rule by the
  // engine) but never on another rule: expand against _lib merged with
  // the rule's own definitions.
  const ctx = mergeContext(loadLibContext(), parsed);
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
    const { alts, notes } = expandAlternatives(violations[vi].body, helpers, setConsts, ctx);
    const altResults: AltResult[] = [];
    for (const body of alts) {
      const { alt, model, buildBaseModel, buildFallbackModel, baseCount, ignored } =
        extractAlternative(body, schemas, setConsts, undefined, ctx);
      // Two-tier check (see extractAlternative): the base model (no
      // split()/lower()-derived constraints) decides whenever it can;
      // the full model is consulted only when the base set is empty or
      // the base check itself is undecided.
      let used = model;
      let res: 'sat' | 'unsat' | 'unknown' | null = null;
      let tierNote: string | null = null;
      const baseModel = baseCount < alt.constraints.length ? buildBaseModel() : null;
      if (baseModel !== null && baseModel.modelledCount > 0) {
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
      if (res === 'unknown') {
        const fallbackModel = buildFallbackModel();
        const fbRes = fallbackModel.modelledCount > 0
          ? await fallbackModel.solver.check() : 'unknown';
        if (fbRes === 'sat' || fbRes === 'unsat') {
          used = fallbackModel;
          res = fbRes;
          tierNote = 'verdict decided by the constraint subset without '
            + 'regex/string-predicate/transform constraints after the full '
            + 'model returned unknown (sound for the full set, as with the base tier)';
        }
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
      if (verdict === 'SAT' && used.modelledCount === 0) {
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
      if (verdict === 'SAT' && used.modelledCount > 0) {
        try {
          modelStr = String(used.solver.model());
        } catch {
          modelStr = null;
        }
      }
      altResults.push({
        verdict,
        n_constraints: alt.constraints.length,
        n_formulas: used.formulas.length - used.weakFormulas,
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
