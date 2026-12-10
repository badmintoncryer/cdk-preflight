/**
 * ルール間チェック: 2 つのルールの発火条件の関係（重複・包含・無合格・排他）を探す。
 *
 * 単一ルールの satisfiability-scan が「Fire(R) が充足可能か」を見るのに対し、
 * こちらは同じテンプレートに対する 2 ルールの発火条件の関係を見る:
 *
 *   EQUIV    Fire(A) ⇔ Fire(B)          完全な二重発火（片方は原則不要）
 *   SUBSUMES Fire(A) ⇒ Fire(B)          A の検出範囲が B に含まれる（二重発火候補）
 *   COVER    ¬Fire(A) ∧ ¬Fire(B) が UNSAT  どちらのルールにも違反しないテンプレートが
 *                                        存在しない（dead rule の裏返しで最も危険）
 *   EXCL     Fire(A) ∧ Fire(B) が UNSAT  同時に発火することは決してない
 *
 * 抽出は satisfiability-scan と共有する（過大近似: モデル化した発火条件は実物を
 * 含む）。そのため自動判定は全て「候補」であり、関係ごとに信頼度が違う:
 * EXCL は証人共有の留保（後述）を除けばほぼ健全だが、SUBSUMES / EQUIV / COVER は
 * 落ちた条件が結論をひっくり返しうるため、裏取りが前提になる。出力では
 * 「候補（強）/（弱）」を区別する:
 *
 *   - 式が 1 つも抽出できなかった選択肢を含むペアは関係判定をしない
 *     （式 0 件の選択肢の否定は恒偽になり、¬Fire が潰れて誰にでも包含される
 *     vacuity を生む。pf-s3express-bucket-zone-mismatch で実測した人工物）。
 *     共発火の有無（OVERLAP か UNKNOWN か）だけを報告する
 *   - SUBSUMES / EQUIV / COVER は、両ルールとも ignored 行が 0 のペアだけを
 *     「候補（強）」とし、それ以外は「候補（弱）」とする。落ちた条件が
 *     相手の条件の否定そのものだった人工物の実例があるため
 *   - リスト要素を読むペアの EXCL は「証人共有の留保つき」として弱に倒す:
 *     モデルは汎用の 1 要素を両ルールで共有するが、実物では 2 ルールは
 *     別々の要素で独立に発火しうる
 *   - クロスリソースルールでは、相手先リソース（別のリソースのプロパティから
 *     たどって得た資源）の読みを当事者と同一視しない。相手先のキーは
 *     ルールローカルに倒し、当事者同士で共有したキーがあるペアだけを候補にする
 *     （宛先バケットの Status と送信元バケットの Status が同一変数に潰れた
 *     人工物の実例があるため）
 *
 * 候補の絞り込み: 全ペア（約 600 万組）は無駄なので、オペランドキーを
 * `<リソースタイプ>|<絶対プロパティパス>` に正規化し（object.get /
 * flatten_list の連鎖解決＋要素の出現順インデックス）、正規化キーを共有する
 * ペアだけを判定する。
 *
 *   crossrule-scan                 全候補ペア（同一サービス内＋サービス間）を判定
 *   crossrule-scan s3 ecs          同一サービス内ペアを挙げたサービスだけに絞る
 *   crossrule-scan --cross-only    サービス間ペアだけを判定
 *   crossrule-scan --index-only    候補生成だけを行い集計を出す（Z3 不要）。
 *                                  候補一覧は --index-out（既定
 *                                  bench/out/crossrule-index.json）にも書く
 *   crossrule-scan --plan <n>      月次ワークフローの matrix 用: 同一サービス内
 *                                  ペアをペア数で均等化した n グループ＋
 *                                  サービス間グループを groups=<JSON> で出す
 *   crossrule-scan --self-test     S3 の裏取り済みペアで判定器を検証する（後述）
 *   crossrule-scan --write-baseline
 *                                  全件実行して弱候補ベースラインを再生成する
 *                                  （新規候補を裏取りした後だけ手で回す）
 *   --out <path>                   出力先（既定 bench/out/crossrule.jsonl）
 *   --baseline <path>              ベースラインの場所
 *                                  （既定 scripts/crossrule-baseline.txt）
 *
 * 弱候補のベースライン運用: 抽出の忠実度が上がるまでは、同じ人工物家族の
 * 弱候補が月次スキャンで繰り返し出る（2026-12-10 の裏取りでは弱候補 136 件中
 * 本物は既知の 1 件のみで、残りは全て「落ちた条件が結論を決めていた」人工物
 * だった）。既知の候補を scripts/crossrule-baseline.txt に凍結し、結果を
 * 「既知 / 新規 / 消滅」に分類して、新規出現と変化だけを目立たせる。
 * COVER 候補と SUBSUMES / EQUIV の「強」候補はベースラインに載せず常時
 * 「新規」として報告する（危険なものを既知の山に埋もれさせないため）。
 * EXCL は強弱とも凍結する: ほぼ健全で危険信号ではなく（実測で強が 262 件）、
 * 常時新規にすると要約が埋まって本当に見るべき候補が埋もれる。EXCL の
 * 出現・消滅自体は新規 / 消滅として表に出る。ベースラインの更新は
 * --write-baseline の明示実行だけにし、自動更新はしない（新規候補が黙って
 * 吸収されるのを防ぐため）。要約は bench/out/crossrule-summary.md にも書き、
 * 月次ワークフローがジョブサマリへ流す。
 *
 * 報告のみで exit は常に 0（Z3 を初期化できない環境でも 0）。satisfiability-scan
 * と同じく CI には載せず、月次ワークフローから回す。
 *
 * 複数サービスを対象にする場合は、サービス単位で子プロセスに分けて実行する:
 * Z3 の式はプロセス全体のコンテキストに溜まり続け、全サービスを 1 プロセスで
 * 回すと WASM の 2GB 上限で落ちる（実測: 約60サービス分で OOM。単一ルールの
 * スキャンを CI でサービス別プロセスに分けるのと同じ理由）。
 */
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import {
  Alternative,
  extractAlternative,
  expandAlternatives,
  initZ3,
  loadLibContext,
  loadSchemas,
  mergeContext,
  parseRego,
  SOLVER_TIMEOUT_MS,
  varTypesOf,
  z3,
} from './satisfiability-scan';
import type {
  Block,
  BoolExpr,
  Constraint,
  Literal,
  Operand,
  ScanContext,
  TypeSchema,
} from './satisfiability-scan';

const ROOT = path.join(__dirname, '..');

// ------------------------------------------------------------ key alignment --
interface ChainInfo {
  pathOf: Map<string, string>;
  typeOf: Map<string, string>;
  rootOf: Map<string, string>;
  elemIndex: Map<string, number>;
}

/**
 * flatten_list / object.get の連鎖をたどり、変数ごとの絶対プロパティパスと
 * 由来のリソース変数（root）を引く。プロトタイプから引き継いだ連鎖解決で、
 * rootOf（相手先判定に使う）を足してある。
 */
function chainInfoOf(body: string[]): ChainInfo {
  const varTypes = varTypesOf(body);
  const pathOf = new Map<string, string>();
  const typeOf = new Map<string, string>();
  const rootOf = new Map<string, string>();
  const elemIndex = new Map<string, number>();
  const elemCountByPath = new Map<string, number>();
  const root = (v: string): string => rootOf.get(v) ?? v;
  const noteElem = (base: string, collPath: string, type: string | undefined, baseVar: string): void => {
    pathOf.set(base, collPath);
    if (type) typeOf.set(base, type);
    rootOf.set(base, root(baseVar));
    const v = base.replace(/\.value$/, '');
    rootOf.set(v, root(baseVar));
    if (!elemIndex.has(v)) {
      const n = elemCountByPath.get(collPath) ?? 0;
      elemCountByPath.set(collPath, n + 1);
      elemIndex.set(v, n);
    }
  };
  for (const line of body) {
    let m = /^some\s+(\w+)\s+in\s+flatten_list\(\s*([\w.]+)\s*,\s*"([^"]+)"\s*\)$/.exec(line);
    if (m) { noteElem(`${m[1]}.value`, `${m[3]}[]`, varTypes.get(m[2]), m[2]); continue; }
    m = /^(\w+)\s*:=\s*flatten_list\(\s*([\w.]+)\s*,\s*"([^"]+)"\s*\)$/.exec(line);
    if (m) {
      pathOf.set(m[1], m[3]);
      const t = varTypes.get(m[2]);
      if (t) typeOf.set(m[1], t);
      rootOf.set(m[1], root(m[2]));
      continue;
    }
    m = /^some\s+(\w+)\s+in\s+([\w.]+)$/.exec(line);
    if (m) {
      const p = pathOf.get(m[2]);
      if (p) noteElem(m[1], `${p}[]`, typeOf.get(m[2]), m[2]);
      continue;
    }
    m = /^(\w+)\s*:=\s*object\.get\(\s*([\w.]+)\s*,\s*"([^"]+)"\s*(?:,.*)?\)$/.exec(line);
    if (m) {
      const p = pathOf.get(m[2]);
      if (p) {
        pathOf.set(m[1], `${p}.${m[3]}`);
        const t = typeOf.get(m[2]);
        if (t) typeOf.set(m[1], t);
        rootOf.set(m[1], root(m[2]));
      }
      continue;
    }
    m = /^(\w+)\s*:=\s*([\w.]+)$/.exec(line);
    if (m) {
      const p = pathOf.get(m[2]);
      if (p) {
        pathOf.set(m[1], p);
        const t = typeOf.get(m[2]);
        if (t) typeOf.set(m[1], t);
        rootOf.set(m[1], root(m[2]));
      }
      continue;
    }
  }
  return { pathOf, typeOf, rootOf, elemIndex };
}

/**
 * 相手先（counterpart）変数の集合: resources_of_type で列挙される変数のうち、
 * 別のリソース変数から導かれたもの（例: 送信元バケットの
 * ReplicationConfiguration から resolve() でたどった宛先バケット）。
 * 当事者（principal）は列挙そのものから得た変数。
 */
function counterpartVarsOf(body: string[]): Set<string> {
  const enumerated = new Set<string>();
  for (const line of body) {
    for (const m of line.matchAll(/(\w+)\s+in\s+resources_of_type\("[^"]+"\)/g)) enumerated.add(m[1]);
  }
  const out = new Set<string>();
  for (const line of body) {
    const m = /^(\w+)\s*:=\s*(.+)$/.exec(line);
    if (!m || !enumerated.has(m[1])) continue;
    // RHS が自分以外の列挙変数を参照する（resolve(u, ...) の u、ヘルパーの引数、
    // flatten_list の base など）なら、その変数は相手先を指す。
    const refs = new Set([...m[2].matchAll(/[A-Za-z_][\w]*/g)].map((x) => x[0]));
    for (const r of refs) {
      if (r !== m[1] && enumerated.has(r)) { out.add(m[1]); break; }
    }
  }
  return out;
}

/**
 * オペランドキーを、2 ルールで比較できる形に正規化する関数を作る。
 * 当事者の読みは `<タイプ>|<絶対パス>` に揃え、相手先の読みと
 * 揃えられないキーは `local:<rule>:<key>` に倒して他ルールと衝突させない。
 */
function makeKeyFn(ruleId: string, body: string[]): (key: string) => string {
  const varTypes = varTypesOf(body);
  const chain = chainInfoOf(body);
  const counterparts = counterpartVarsOf(body);
  const local = (key: string): string => `local:${ruleId}:${key}`;
  const rootOfVar = (obj: string): string | undefined => {
    if (varTypes.has(obj)) return obj;
    return chain.rootOf.get(obj);
  };
  const norm = (key: string): string => {
    const i = key.indexOf('|');
    if (i < 0) return local(key);
    const obj = key.slice(0, i);
    const rest = key.slice(i + 1);
    const root = rootOfVar(obj);
    if (root !== undefined && counterparts.has(root)) return local(key);
    if (rest.startsWith('Properties.')) {
      const t = varTypes.get(obj) ?? chain.typeOf.get(obj);
      return t && root !== undefined ? `${t}|${rest}` : local(key);
    }
    const p = chain.pathOf.get(obj);
    const t = chain.typeOf.get(obj);
    if (p && t && root !== undefined) {
      const idx = chain.elemIndex.get(obj.replace(/\.value$/, ''));
      const disc = idx !== undefined && p.endsWith('[]') ? `@${idx}` : '';
      return `${t}|${p}${disc}.${rest}`;
    }
    return local(key);
  };
  return (key: string) => {
    // 派生変数名はオペランドキーを包む（linearExpr / addCmp 側の命名）
    for (const pre of ['numof:', 'free:']) {
      if (key.startsWith(pre)) {
        const inner = norm(key.slice(pre.length));
        return inner.startsWith('local:') ? inner : `${pre}${inner}`;
      }
    }
    return norm(key);
  };
}

// ------------------------------------------------------------------- rules --
interface RuleAlts {
  id: string;
  service: string;
  blocks: string[][][]; // block -> alternative -> body lines
  setConsts: Map<string, Literal['v'][]>;
  ctx: ScanContext;
}

function loadRuleAlts(service: string, id: string): RuleAlts {
  const dir = path.join(ROOT, 'rules', service, id);
  const rego = fs.readFileSync(path.join(dir, 'rule.rego'), 'utf8');
  const parsed = parseRego(rego);
  const { blocks, setConsts } = parsed;
  // Phase 4: expand against _lib merged with the rule's own definitions,
  // exactly as satisfiability-scan does. Without this, existence-helper
  // conditions stayed ignored and manufactured weak SUBSUMES/EQUIV
  // candidates (135 of 136 triaged weak candidates were that artifact).
  const ctx = mergeContext(loadLibContext(), parsed);
  const helpers = new Map<string, Block[]>();
  const violations: Block[] = [];
  for (const b of blocks) {
    if (b.name === 'violation') violations.push(b);
    else {
      if (!helpers.has(b.name)) helpers.set(b.name, []);
      helpers.get(b.name)!.push(b);
    }
  }
  const out: string[][][] = [];
  for (const v of violations) {
    const { alts } = expandAlternatives(v.body, helpers, setConsts, ctx);
    out.push(alts);
  }
  return { id, service, blocks: out, setConsts, ctx };
}

function listRules(): { service: string; id: string }[] {
  const rulesRoot = path.join(ROOT, 'rules');
  const out: { service: string; id: string }[] = [];
  for (const svc of fs.readdirSync(rulesRoot).sort()) {
    const svcDir = path.join(rulesRoot, svc);
    if (!fs.statSync(svcDir).isDirectory() || svc.startsWith('_')) continue;
    for (const id of fs.readdirSync(svcDir).sort()) {
      if (fs.existsSync(path.join(svcDir, id, 'rule.rego'))) out.push({ service: svc, id });
    }
  }
  return out;
}

function operandKey(op: Operand): string | null {
  if (op.kind === 'value' || op.kind === 'num' || op.kind === 'defaulted') return op.key;
  if (op.kind === 'lower' || op.kind === 'upper' || op.kind === 'trim'
    || op.kind === 'substr' || op.kind === 'replace') return operandKey(op.source);
  if (op.kind === 'strcat') {
    for (const part of op.parts) {
      const k = operandKey(part);
      if (k) return k;
    }
  }
  return null;
}

function constraintKeys(alt: Alternative): string[] {
  const keys: string[] = [];
  // Constraint keys only: binding keys after _lib expansion include
  // every intermediate props/object read, which forms cliques around
  // shared container paths without discriminating pairs.
  for (const c of alt.constraints as Constraint[]) {
    if (c.type === 'present') {
      if (!c.weak) keys.push(c.key);
    } else if (c.type === 'in' || c.type === 'notin' || c.type === 'strpred'
      || c.type === 'regex') {
      const k = operandKey(c.op);
      if (k) keys.push(k);
    } else if (c.type === 'cmp') {
      const a = operandKey(c.lo);
      const b = operandKey(c.ro);
      if (a) keys.push(a);
      if (b) keys.push(b);
    }
  }
  return keys;
}

/** 正規化できた（= ルール間で比較できる）キーの集合。Z3 は使わない。 */
function alignedKeysOf(r: RuleAlts): Set<string> {
  const out = new Set<string>();
  for (const block of r.blocks) {
    for (const body of block) {
      const alt = new Alternative(r.setConsts, r.ctx);
      for (const line of body) alt.parseLine(line);
      alt.finalize();
      const keyFn = makeKeyFn(r.id, body);
      for (const k of constraintKeys(alt)) {
        const nk = keyFn(k);
        if (!nk.startsWith('local:')) out.add(nk);
      }
    }
  }
  return out;
}

interface CandidatePair { a: string; b: string; shared: string[] }

function candidatePairs(rules: { service: string; id: string }[]): {
  pairs: CandidatePair[];
  rulesWithKeys: number;
  distinctKeys: number;
} {
  const byKey = new Map<string, string[]>();
  let rulesWithKeys = 0;
  for (const { service, id } of rules) {
    const keys = alignedKeysOf(loadRuleAlts(service, id));
    if (keys.size) rulesWithKeys += 1;
    for (const k of keys) {
      if (!byKey.has(k)) byKey.set(k, []);
      byKey.get(k)!.push(id);
    }
  }
  const pairMap = new Map<string, CandidatePair>();
  for (const [k, ids] of byKey) {
    // Keys shared by very many rules (a destination-configuration
    // object every rule in the service guards on, after _lib expansion)
    // do not discriminate pairs; they only form cliques. A genuine
    // pair shares a rarer key as well.
    if (ids.length > 12) continue;
    for (let i = 0; i < ids.length; i++) {
      for (let j = i + 1; j < ids.length; j++) {
        const [a, b] = ids[i] < ids[j] ? [ids[i], ids[j]] : [ids[j], ids[i]];
        const pk = `${a}\n${b}`;
        if (!pairMap.has(pk)) pairMap.set(pk, { a, b, shared: [] });
        pairMap.get(pk)!.shared.push(k);
      }
    }
  }
  return { pairs: [...pairMap.values()], rulesWithKeys, distinctKeys: byKey.size };
}

// -------------------------------------------------------------- pair checks --
interface AltF {
  formulas: BoolExpr[];
  modelled: number;
  ignored: number;
  usesElem: boolean;
}

interface RuleF {
  id: string;
  service: string;
  alts: AltF[];
  /** 全選択肢に 1 つ以上の式があるか。無いペアは関係判定をしない（vacuity 対策）。 */
  judgeable: boolean;
  totalIgnored: number;
}

async function buildRuleF(r: RuleAlts, schemas: Map<string, TypeSchema>): Promise<RuleF> {
  const alts: AltF[] = [];
  let totalIgnored = 0;
  for (const block of r.blocks) {
    for (const body of block) {
      const keyFn = makeKeyFn(r.id, body);
      const { alt, model, ignored } = extractAlternative(body, schemas, r.setConsts, keyFn, r.ctx);
      totalIgnored += ignored.length;
      const usesElem = constraintKeys(alt).some((k) => keyFn(k).includes('[]'));
      alts.push({ formulas: model.nonWeakFormulas(), modelled: model.modelledCount, ignored: ignored.length, usesElem });
    }
  }
  return {
    id: r.id,
    service: r.service,
    alts,
    judgeable: alts.length > 0 && alts.every((a) => a.modelled > 0),
    totalIgnored,
  };
}

type Sat = 'sat' | 'unsat' | 'unknown';

async function checkSat(sets: BoolExpr[][]): Promise<Sat> {
  const s = new (z3().Solver)();
  s.set('timeout', SOLVER_TIMEOUT_MS);
  for (const fs of sets) for (const f of fs) s.add(f);
  return (await s.check()) as Sat;
}

function notFireClauses(r: RuleF): BoolExpr[] {
  return r.alts.map((a) => z3().Or(...a.formulas.map((f) => z3().Not(f))));
}

type Strength = 'strong' | 'weak' | null;

/** ベースライン分類。候補でないペア（OVERLAP / UNKNOWN）は null。 */
type BaselineClass = 'known' | 'new' | null;

interface PairResult {
  a: string;
  b: string;
  serviceA: string;
  serviceB: string;
  shared: string[];
  label: string;
  strength: Strength;
  excl: boolean | null;
  subAB: boolean | null;
  subBA: boolean | null;
  cover: boolean | null;
  partition: boolean | null;
  jointSat: boolean | null;
  usesElem: boolean;
  judgeable: boolean;
  ignoredA: number;
  ignoredB: number;
  solverUnknowns: number;
  baseline: BaselineClass;
}

async function checkPair(A: RuleF, B: RuleF, shared: string[]): Promise<PairResult> {
  let unknowns = 0;
  const usesElem = [...A.alts, ...B.alts].some((a) => a.usesElem);
  const res: PairResult = {
    a: A.id, b: B.id, serviceA: A.service, serviceB: B.service, shared,
    label: 'UNKNOWN', strength: null,
    excl: null, subAB: null, subBA: null, cover: null, partition: null, jointSat: null,
    usesElem, judgeable: A.judgeable && B.judgeable,
    ignoredA: A.totalIgnored, ignoredB: B.totalIgnored, solverUnknowns: 0,
    baseline: null,
  };
  let anySat = false;
  let allUnsat = true;
  for (const a of A.alts) {
    for (const b of B.alts) {
      const r = await checkSat([a.formulas, b.formulas]);
      if (r === 'unknown') { unknowns += 1; allUnsat = false; }
      else if (r === 'sat') { anySat = true; allUnsat = false; }
    }
  }
  res.jointSat = anySat;
  if (res.judgeable) {
    res.excl = allUnsat && unknowns === 0;
    const nfB = notFireClauses(B);
    let subAB = true;
    for (const a of A.alts) {
      const r = await checkSat([a.formulas, nfB]);
      if (r !== 'unsat') { if (r === 'unknown') unknowns += 1; subAB = false; break; }
    }
    res.subAB = subAB;
    const nfA = notFireClauses(A);
    let subBA = true;
    for (const b of B.alts) {
      const r = await checkSat([b.formulas, nfA]);
      if (r !== 'unsat') { if (r === 'unknown') unknowns += 1; subBA = false; break; }
    }
    res.subBA = subBA;
    const rc = await checkSat([nfA, nfB]);
    if (rc === 'unknown') unknowns += 1;
    res.cover = rc === 'unsat';
    res.partition = res.cover === true && res.excl === true;
  }
  res.solverUnknowns = unknowns;
  const clean = A.totalIgnored === 0 && B.totalIgnored === 0;
  if (res.subAB && res.subBA) { res.label = 'EQUIV-candidate'; res.strength = clean ? 'strong' : 'weak'; }
  else if (res.subAB || res.subBA) { res.label = 'SUBSUMES-candidate'; res.strength = clean ? 'strong' : 'weak'; }
  else if (res.cover) { res.label = 'COVER-candidate'; res.strength = clean ? 'strong' : 'weak'; }
  else if (res.excl) { res.label = 'EXCL-candidate'; res.strength = usesElem ? 'weak' : 'strong'; }
  else if (res.jointSat) res.label = 'OVERLAP';
  return res;
}

// -------------------------------------------------------------------- main --
function summarize(results: PairResult[]): Record<string, number> {
  const counts = new Map<string, number>();
  for (const r of results) {
    const key = r.strength ? `${r.label} (${r.strength})` : r.label;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return Object.fromEntries([...counts.entries()].sort());
}

// ---------------------------------------------------------------- baseline --
const BASELINE_PATH = path.join(ROOT, 'scripts', 'crossrule-baseline.txt');

/**
 * ベースラインに載せられる候補か。COVER 候補と SUBSUMES / EQUIV の「強」候補は
 * 常時「新規」として目立たせ、それ以外（弱候補と EXCL）は凍結する（ヘッダー参照）。
 */
function baselineEligible(r: PairResult): boolean {
  if (r.label === 'EXCL-candidate') return true;
  return r.strength === 'weak'
    && (r.label === 'SUBSUMES-candidate' || r.label === 'EQUIV-candidate');
}

/**
 * 候補の正規形 1 行。ベースラインの行そのものがキーになる。
 * SUBSUMES は向き（狭い側 ⇒ 広い側）まで含める: 向きが変われば別の候補として
 * 新規＋消滅で表に出る。a / b は辞書順なので向きは subAB / subBA で決める。
 */
function baselineLineOf(r: PairResult): string {
  if (r.label === 'SUBSUMES-candidate') {
    return r.subAB
      ? `SUBSUMES weak ${r.serviceA}/${r.a} => ${r.serviceB}/${r.b}`
      : `SUBSUMES weak ${r.serviceB}/${r.b} => ${r.serviceA}/${r.a}`;
  }
  if (r.label === 'EQUIV-candidate') return `EQUIV weak ${r.serviceA}/${r.a} <=> ${r.serviceB}/${r.b}`;
  return `EXCL ${r.strength} ${r.serviceA}/${r.a} x ${r.serviceB}/${r.b}`;
}

interface BaselineEntry {
  line: string;
  serviceA: string;
  serviceB: string;
}

function parseBaselineLine(line: string): BaselineEntry | null {
  const m = /^(?:(?:SUBSUMES|EQUIV) weak|EXCL (?:weak|strong)) ([\w-]+)\/[\w-]+ (?:=>|<=>|x) ([\w-]+)\/[\w-]+$/.exec(line);
  return m ? { line, serviceA: m[1], serviceB: m[2] } : null;
}

function readBaseline(baselinePath: string): { entries: BaselineEntry[]; invalid: string[] } {
  if (!fs.existsSync(baselinePath)) return { entries: [], invalid: [] };
  const entries: BaselineEntry[] = [];
  const invalid: string[] = [];
  for (const raw of fs.readFileSync(baselinePath, 'utf8').split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const entry = parseBaselineLine(line);
    if (entry) entries.push(entry);
    else invalid.push(line);
  }
  return { entries, invalid };
}

interface BaselineDiff {
  known: PairResult[];
  /** 新規候補: COVER・強・ベースラインに無い弱。裏取りの対象はこれだけ。 */
  fresh: PairResult[];
  /** ベースラインに在るのに今回出なかったもの（抽出強化で人工物が消えた等）。 */
  gone: BaselineEntry[];
}

/**
 * 結果をベースラインと突き合わせて分類する（各行の baseline フィールドも埋める）。
 * gone は今回の実行範囲（inScope）に入る行だけを数える: サービスを絞った実行で
 * 範囲外の行まで「消滅」と報告しないため。強弱や関係が変わったペアは、
 * 旧い行が gone、新しい候補が fresh として両方表に出る。
 */
function classifyBaseline(
  results: PairResult[],
  entries: BaselineEntry[],
  inScope: (e: BaselineEntry) => boolean,
): BaselineDiff {
  const knownLines = new Set(entries.map((e) => e.line));
  const seen = new Set<string>();
  const known: PairResult[] = [];
  const fresh: PairResult[] = [];
  for (const r of results) {
    if (r.label === 'OVERLAP' || r.label === 'UNKNOWN') { r.baseline = null; continue; }
    if (baselineEligible(r)) {
      const line = baselineLineOf(r);
      seen.add(line);
      if (knownLines.has(line)) { r.baseline = 'known'; known.push(r); continue; }
    }
    r.baseline = 'new';
    fresh.push(r);
  }
  const gone = entries.filter((e) => inScope(e) && !seen.has(e.line));
  return { known, fresh, gone };
}

function baselineFileText(lines: string[]): string {
  const today = new Date().toISOString().slice(0, 10);
  return [
    '# scripts/crossrule-scan.ts の候補ベースライン。月次スキャンで繰り返し出る',
    '# 既知の候補（SUBSUMES / EQUIV の弱と EXCL の強弱）を凍結し、新規出現と消滅',
    '# だけを目立たせるためのもの。2026-12-10 の裏取りでは弱候補 136 件中、本物は',
    '# 既知の S3 1 件（解消済み）のみで、残りは全て「落ちた条件が結論を決めて',
    '# いた」人工物だった。COVER 候補と SUBSUMES / EQUIV の「強」候補はここに',
    '# 載せず、常時新規として報告する。EXCL はほぼ健全で危険信号ではないため',
    '# 強も含めて凍結する（出現・消滅自体は新規 / 消滅として表に出る）。',
    '#',
    '# 更新手順: 月次スキャンで新規候補が出たら裏取りし、人工物と確定したものだけを',
    '# 取り込むため、全件実行で再生成する:',
    '#   npx projen crossrule-scan -- --write-baseline',
    '# 自動更新はしない（新規候補が黙って吸収されるのを防ぐため）。抽出強化で人工物が',
    '# 消えたら、消滅として報告される行も再生成で落とす。',
    '#',
    '# 書式: <関係> <強弱> <service>/<rule-id> <向き> <service>/<rule-id>',
    '#   SUBSUMES は 狭い側 => 広い側、EQUIV は <=>, EXCL は x',
    `# 生成: ${today}（候補 ${lines.length} 件）`,
    '',
    ...lines,
    '',
  ].join('\n');
}

function summaryMarkdown(
  results: PairResult[],
  diff: BaselineDiff,
  scopeLabel: string,
  regenerated: boolean,
): string {
  const counts = summarize(results);
  const cap = 50;
  const lines: string[] = [
    `## crossrule-scan (${scopeLabel})`,
    '',
    `- pairs judged: ${results.length}`,
    ...Object.entries(counts).map(([k, v]) => `  - ${k}: ${v}`),
    `- baseline: known ${diff.known.length} / new ${diff.fresh.length} / gone ${diff.gone.length}`,
  ];
  if (regenerated) lines.push('- note: baseline was (re)generated in this run (--write-baseline)');
  lines.push('', '### New candidates (needs triage)', '');
  if (!diff.fresh.length) lines.push('None.');
  for (const r of diff.fresh.slice(0, cap)) {
    lines.push(`- ${r.label} (${r.strength}) ${r.serviceA}/${r.a} x ${r.serviceB}/${r.b}`);
  }
  if (diff.fresh.length > cap) lines.push(`- ... and ${diff.fresh.length - cap} more (see crossrule.jsonl)`);
  lines.push('', '### Gone from baseline', '');
  if (!diff.gone.length) lines.push('None.');
  for (const e of diff.gone.slice(0, cap)) lines.push(`- ${e.line}`);
  if (diff.gone.length > cap) lines.push(`- ... and ${diff.gone.length - cap} more`);
  lines.push('');
  return lines.join('\n');
}

interface EmitOptions {
  out: string;
  baselinePath: string;
  writeBaseline: boolean;
  inScope: (e: BaselineEntry) => boolean;
  scopeLabel: string;
}

/** 結果 jsonl と要約 markdown を書き、ベースライン分類をコンソールにも出す。 */
function emitResults(results: PairResult[], opts: EmitOptions): void {
  if (opts.writeBaseline) {
    const lines = results.filter(baselineEligible).map(baselineLineOf).sort();
    fs.writeFileSync(opts.baselinePath, baselineFileText(lines));
    console.log(`wrote baseline (${lines.length} candidates) to ${opts.baselinePath}`);
  }
  const { entries, invalid } = readBaseline(opts.baselinePath);
  for (const l of invalid) console.error(`crossrule-scan: ignoring unparsable baseline line: ${l}`);
  const diff = classifyBaseline(results, entries, opts.inScope);
  fs.mkdirSync(path.dirname(opts.out), { recursive: true });
  fs.writeFileSync(opts.out, results.map((r) => JSON.stringify(r)).join('\n') + (results.length ? '\n' : ''));
  const summaryPath = path.join(path.dirname(opts.out), 'crossrule-summary.md');
  fs.writeFileSync(summaryPath, summaryMarkdown(results, diff, opts.scopeLabel, opts.writeBaseline));
  console.log(JSON.stringify(summarize(results), null, 2));
  console.log(`baseline: known=${diff.known.length} new=${diff.fresh.length} gone=${diff.gone.length}`);
  for (const r of diff.fresh) console.log(`NEW ${r.label} (${r.strength}) ${r.a} x ${r.b}`);
  for (const e of diff.gone) console.log(`GONE ${e.line}`);
  console.log(`wrote ${opts.out} and ${summaryPath}`);
}

async function runPairs(
  targets: CandidatePair[],
  svcOf: Map<string, string>,
  schemas: Map<string, TypeSchema>,
): Promise<PairResult[]> {
  const cache = new Map<string, RuleF>();
  const getRule = async (id: string): Promise<RuleF> => {
    if (!cache.has(id)) cache.set(id, await buildRuleF(loadRuleAlts(svcOf.get(id)!, id), schemas));
    return cache.get(id)!;
  };
  const results: PairResult[] = [];
  let done = 0;
  for (const p of targets) {
    results.push(await checkPair(await getRule(p.a), await getRule(p.b), p.shared));
    done += 1;
    if (done % 25 === 0) console.log(`  ${done}/${targets.length}`);
  }
  return results;
}

/** ベースライン分類の単体確認（合成の PairResult で、Z3 不要）。 */
function baselineSelfTest(): string[] {
  const failures: string[] = [];
  const mk = (over: Partial<PairResult>): PairResult => ({
    a: 'pf-a', b: 'pf-b', serviceA: 'svc1', serviceB: 'svc1', shared: [],
    label: 'SUBSUMES-candidate', strength: 'weak',
    excl: false, subAB: true, subBA: false, cover: false, partition: false, jointSat: true,
    usesElem: false, judgeable: true, ignoredA: 1, ignoredB: 1, solverUnknowns: 0,
    baseline: null,
    ...over,
  });
  const weakSub = mk({});
  const line = baselineLineOf(weakSub);
  if (line !== 'SUBSUMES weak svc1/pf-a => svc1/pf-b') failures.push(`baseline line format: ${line}`);
  const parsed = parseBaselineLine(line);
  if (!parsed || parsed.serviceA !== 'svc1' || parsed.serviceB !== 'svc1') {
    failures.push(`baseline line round-trip: ${JSON.stringify(parsed)}`);
  }
  // 向きが逆なら別の行になる（向きの変化は新規＋消滅で表に出る）
  if (baselineLineOf(mk({ subAB: false, subBA: true })) === line) {
    failures.push('baseline line ignores SUBSUMES direction');
  }
  const entries: BaselineEntry[] = [
    parsed!,
    parseBaselineLine('EQUIV weak svc2/pf-c <=> svc2/pf-d')!,
    parseBaselineLine('EXCL weak svc1/pf-e x svc2/pf-f')!,
    parseBaselineLine('EXCL strong svc1/pf-i x svc1/pf-j')!,
  ];
  const results = [
    mk({}), // ベースライン一致 -> known
    mk({ label: 'EXCL-candidate', strength: 'strong', a: 'pf-i', b: 'pf-j' }), // EXCL は強も凍結対象 -> known
    mk({ a: 'pf-g', b: 'pf-h' }), // 弱だが未登録 -> new
    mk({ strength: 'strong' }), // SUBSUMES の強はベースラインに同じペアがあっても new
    mk({ label: 'COVER-candidate', subAB: false }), // COVER は弱でも new
    mk({ label: 'OVERLAP', strength: null }), // 候補でない -> 分類なし
  ];
  const diff = classifyBaseline(results, entries, () => true);
  if (diff.known.length !== 2 || diff.known.some((r) => r.baseline !== 'known')) {
    failures.push(`baseline known: ${diff.known.length}`);
  }
  if (diff.fresh.length !== 3 || diff.fresh.some((r) => r.baseline !== 'new')) {
    failures.push(`baseline fresh: ${diff.fresh.map((r) => `${r.label}/${r.strength}`).join(', ')}`);
  }
  // svc2 の EQUIV とサービス間の EXCL は今回出ていないので gone（全範囲実行）
  if (diff.gone.length !== 2) failures.push(`baseline gone (full scope): ${diff.gone.length}`);
  // svc1 だけの実行では範囲外の行を gone に数えない
  const scoped = classifyBaseline(
    [mk({}), mk({ label: 'EXCL-candidate', strength: 'strong', a: 'pf-i', b: 'pf-j' })],
    entries,
    (e) => e.serviceA === 'svc1' && e.serviceB === 'svc1',
  );
  if (scoped.gone.length !== 0) failures.push(`baseline gone (scoped): ${scoped.gone.length}`);
  return failures;
}

async function selfTest(): Promise<number> {
  // S3 の裏取り済みペア（設計レポート §5）で判定器を検証する:
  // 本物 EXCL のうち残る 4 件は候補として残り、人工物は
  // 対策（式数基準・相手先分離・強弱の格付け）で消えるか弱に落ちること。
  // 本物 SUBSUMES 1 件（versioning-suspended-with-replication ⇒
  // replication-requires-versioning）は、包含される側のルールを削除して
  // 診断を requires 側の分岐に統合したため解消済み（ペア自体が存在しない）。
  const { schemas } = loadSchemas();
  const rules = listRules().filter((r) => r.service === 's3');
  const { pairs } = candidatePairs(rules);
  const svcOf = new Map(rules.map((r) => [r.id, r.service]));
  const results = await runPairs(pairs, svcOf, schemas);
  const byPair = new Map(results.map((r) => [`${r.a}\n${r.b}`, r]));
  const get = (a: string, b: string): PairResult | undefined => byPair.get(a < b ? `${a}\n${b}` : `${b}\n${a}`);
  const failures: string[] = [...baselineSelfTest()];
  const expect = (a: string, b: string, ok: (r: PairResult) => boolean, what: string): void => {
    const r = get(a, b);
    if (!r) { failures.push(`pair not judged: ${a} x ${b} (${what})`); return; }
    if (!ok(r)) failures.push(`${a} x ${b}: expected ${what}, got ${r.label} (${r.strength})`);
  };
  const isExcl = (r: PairResult): boolean => r.label === 'EXCL-candidate';
  expect('pf-s3-bucket-name-double-dot', 'pf-s3-bucket-name-ip-address', isExcl, 'EXCL (verified)');
  expect('pf-s3-bucket-name-ip-address', 'pf-s3-bucket-name-reserved-prefix', isExcl, 'EXCL (verified)');
  expect('pf-s3-bucket-name-ip-address', 'pf-s3-bucket-name-reserved-suffix', isExcl, 'EXCL (verified)');
  expect('pf-s3-objectlock-versioning-suspended', 'pf-s3-replication-role-trust', isExcl, 'EXCL (verified)');
  // vacuity 人工物: zone-mismatch への SUBSUMES は式数基準で消える
  for (const other of ['pf-s3express-bucket-location-region', 'pf-s3express-bucket-redundancy-location',
    'pf-s3express-bucket-name-dot', 'pf-s3express-bucket-name-reserved-prefix', 'pf-s3express-bucket-name-suffix']) {
    const r = get(other, 'pf-s3express-bucket-zone-mismatch');
    if (r && (r.label === 'SUBSUMES-candidate' || r.label === 'EQUIV-candidate')) {
      failures.push(`${other} x pf-s3express-bucket-zone-mismatch: vacuity artifact survived as ${r.label}`);
    }
  }
  // クロスリソース人工物: dest-versioning が絡む SUBSUMES/EQUIV は相手先分離で消える
  for (const other of ['pf-s3-objectlock-versioning-suspended']) {
    const r = get(other, 'pf-s3-replication-dest-versioning');
    if (r && (r.label === 'SUBSUMES-candidate' || r.label === 'EQUIV-candidate')) {
      failures.push(`${other} x pf-s3-replication-dest-versioning: cross-resource artifact survived as ${r.label}`);
    }
  }
  // 証人共有の EXCL は弱（留保つき）に格付けされる。フェーズ4の候補生成
  // （頻出キーの除外）では、このペアは共有キーが要素コンテナ
  // Rules[]@0 だけのため候補自体から外れることがある。その場合も
  // 人工物が消えたものとして合格とする。
  const witnessPair = get('pf-s3-lifecycle-delete-marker-exclusive', 'pf-s3-lifecycle-rule-no-action');
  if (witnessPair && !(witnessPair.label === 'EXCL-candidate' && witnessPair.strength === 'weak')) {
    failures.push(`pf-s3-lifecycle-delete-marker-exclusive x pf-s3-lifecycle-rule-no-action: expected EXCL (weak, witness sharing) or not a candidate, got ${witnessPair.label} (${witnessPair.strength})`);
  }
  if (results.some((r) => r.label === 'COVER-candidate')) failures.push('COVER candidate in s3');
  if (failures.length) {
    console.log('crossrule-scan --self-test FAILED:');
    for (const f of failures) console.log(' -', f);
    return 1;
  }
  console.log(`crossrule-scan --self-test OK: ${results.length} s3 pairs, ${JSON.stringify(summarize(results))}`);
  return 0;
}

async function main(): Promise<number> {
  const argv = process.argv.slice(2);
  const indexOnly = argv.includes('--index-only');
  const crossOnly = argv.includes('--cross-only');
  const selfTestFlag = argv.includes('--self-test');
  const writeBaseline = argv.includes('--write-baseline');
  let planGroups = 0;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--plan' && i + 1 < argv.length) planGroups = parseInt(argv[++i], 10);
  }
  let out = path.join(ROOT, 'bench', 'out', 'crossrule.jsonl');
  let indexOut = path.join(ROOT, 'bench', 'out', 'crossrule-index.json');
  let baselinePath = BASELINE_PATH;
  const services: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--out' && i + 1 < argv.length) out = argv[++i];
    else if (argv[i] === '--index-out' && i + 1 < argv.length) indexOut = argv[++i];
    else if (argv[i] === '--baseline' && i + 1 < argv.length) baselinePath = path.resolve(argv[++i]);
    else if (argv[i] === '--plan') i += 1; // 値は上のループで読んだ
    else if (!argv[i].startsWith('--')) services.push(argv[i]);
  }
  if (writeBaseline && (services.length || crossOnly || indexOnly || selfTestFlag || planGroups > 0)) {
    // 部分実行でベースラインを上書きすると範囲外の既知候補が消えるため、全件実行だけに限る
    console.error('crossrule-scan: --write-baseline needs a full run (no service filter or other mode)');
    return 1;
  }
  const inScope = (e: BaselineEntry): boolean => {
    if (crossOnly) return e.serviceA !== e.serviceB;
    if (services.length) return e.serviceA === e.serviceB && services.includes(e.serviceA);
    return true;
  };
  const scopeLabel = crossOnly ? 'cross-service pairs' : services.length ? services.join(' ') : 'all services';
  const emitOpts: EmitOptions = { out, baselinePath, writeBaseline, inScope, scopeLabel };

  const allRules = listRules();
  const svcOfAll = new Map(allRules.map((r) => [r.id, r.service]));
  const scoped = services.length ? allRules.filter((r) => services.includes(r.service)) : allRules;
  const { pairs, rulesWithKeys, distinctKeys } = candidatePairs(scoped);
  const sameSvc = pairs.filter((p) => svcOfAll.get(p.a) === svcOfAll.get(p.b));
  const crossSvc = pairs.filter((p) => svcOfAll.get(p.a) !== svcOfAll.get(p.b));
  if (planGroups > 0) {
    // 月次ワークフローの plan ジョブ用: 集計は stderr に逃がし、stdout には
    // groups=<JSON> の 1 行だけを出す（GITHUB_OUTPUT にそのまま流すため）。
    console.error(`rules=${scoped.length} withAlignedKeys=${rulesWithKeys} distinctKeys=${distinctKeys} `
      + `candidatePairs=${pairs.length} (sameService=${sameSvc.length}, crossService=${crossSvc.length})`);
    const perSvc = new Map<string, number>();
    for (const p of sameSvc) perSvc.set(svcOfAll.get(p.a)!, (perSvc.get(svcOfAll.get(p.a)!) ?? 0) + 1);
    const bins: { services: string[]; pairs: number }[] = Array.from({ length: planGroups }, () => ({ services: [], pairs: 0 }));
    for (const [svc, n] of [...perSvc.entries()].sort((a, b) => b[1] - a[1])) {
      const bin = bins.reduce((min, b) => (b.pairs < min.pairs ? b : min));
      bin.services.push(svc);
      bin.pairs += n;
    }
    const groups = bins
      .filter((b) => b.services.length)
      .map((b, i) => ({ name: `crossrule-${i + 1}`, services: b.services.sort().join(' ') }));
    if (crossSvc.length) groups.push({ name: 'crossrule-cross', services: '--cross-only' });
    console.log(`groups=${JSON.stringify(groups)}`);
    return 0;
  }
  console.log(`rules=${scoped.length} withAlignedKeys=${rulesWithKeys} distinctKeys=${distinctKeys} `
    + `candidatePairs=${pairs.length} (sameService=${sameSvc.length}, crossService=${crossSvc.length})`);
  if (indexOnly) {
    fs.mkdirSync(path.dirname(indexOut), { recursive: true });
    fs.writeFileSync(indexOut, JSON.stringify({
      rules: scoped.length,
      rulesWithAlignedKeys: rulesWithKeys,
      distinctKeys,
      pairs: pairs.map((p) => ({ a: p.a, b: p.b, serviceA: svcOfAll.get(p.a), serviceB: svcOfAll.get(p.b), shared: p.shared })),
    }, null, 1));
    console.log(`wrote ${indexOut}`);
    return 0;
  }

  if (!(await initZ3())) {
    console.error('crossrule-scan: z3-solver could not be initialised; skipping');
    return 0;
  }
  if (selfTestFlag) return selfTest();

  const { schemas } = loadSchemas();
  const targets = crossOnly ? crossSvc : services.length ? sameSvc : pairs;
  const byService = new Map<string, CandidatePair[]>();
  for (const p of targets) {
    const key = svcOfAll.get(p.a) === svcOfAll.get(p.b) ? svcOfAll.get(p.a)! : '<cross>';
    if (!byService.has(key)) byService.set(key, []);
    byService.get(key)!.push(p);
  }
  const groups = [...byService.entries()].sort();
  if (process.env.CROSSRULE_CHILD !== '1' && groups.length > 1) {
    // サービス単位で子プロセスに分ける（ヘッダー参照: Z3 WASM の上限対策）。
    // 子は対象サービスだけを絞って同じ入口を再帰し、結果 jsonl を親が束ねる。
    const merged: PairResult[] = [];
    const failed = new Set<string>();
    for (const [svc] of groups) {
      const tmp = `${out}.${svc.replace(/[^\w-]/g, '_')}.part.jsonl`;
      const childArgs = svc === '<cross>' ? ['--cross-only'] : [svc];
      console.log(`service ${svc}: spawning child process`);
      const r = spawnSync(
        'npx',
        ['ts-node', '--project', 'test/tsconfig.json', __filename, ...childArgs, '--out', tmp],
        { stdio: 'inherit', env: { ...process.env, CROSSRULE_CHILD: '1' } },
      );
      if (r.status !== 0 || !fs.existsSync(tmp)) {
        console.error(`crossrule-scan: child for ${svc} failed (status ${r.status}); its pairs are missing from this report`);
        failed.add(svc);
        continue;
      }
      for (const line of fs.readFileSync(tmp, 'utf8').split('\n')) {
        if (line.trim()) merged.push(JSON.parse(line) as PairResult);
      }
      fs.rmSync(tmp);
    }
    if (writeBaseline && failed.size) {
      console.error(`crossrule-scan: not writing baseline; child process failed for: ${[...failed].join(', ')}`);
    }
    // 子が落ちたサービスの行は「消滅」と誤報しないよう gone 判定から外す
    emitResults(merged, {
      ...emitOpts,
      writeBaseline: writeBaseline && failed.size === 0,
      inScope: (e) => emitOpts.inScope(e)
        && !failed.has(e.serviceA) && !failed.has(e.serviceB)
        && !(failed.has('<cross>') && e.serviceA !== e.serviceB),
    });
    return 0;
  }
  const results: PairResult[] = [];
  for (const [svc, ps] of groups) {
    console.log(`service ${svc}: ${ps.length} pairs`);
    results.push(...await runPairs(ps, svcOfAll, schemas));
  }
  if (process.env.CROSSRULE_CHILD === '1') {
    // 子プロセスは部分 jsonl だけを書く。ベースライン分類と要約は、
    // 全範囲を見ている親（emitResults）側で行う。
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, results.map((r) => JSON.stringify(r)).join('\n') + (results.length ? '\n' : ''));
    console.log(JSON.stringify(summarize(results), null, 2));
    console.log(`wrote ${out}`);
    return 0;
  }
  emitResults(results, emitOpts);
  return 0;
}

main().then(
  (code) => process.exit(code),
  (err) => {
    console.error(err);
    process.exit(1);
  },
);
