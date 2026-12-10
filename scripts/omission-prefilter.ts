/**
 * omission スイープの事前フィルタ（案C）のシャドー検査フェーズ。
 *
 * 背景: omission 変異体の評価（validateTemplate）の約4割は、エンジン組み込みの
 * ERROR/FATAL で棄却されて主張になり得ない。その支配要因は SCHEMA/F3003
 * （「'X' is a required property」＝スキーマ必須プロパティの省略）で、原理的には
 * 評価前に静的に予測できる。予測が正確なら、その変異体の評価をスキップしても
 * ラチェットの結果は完全に保存される。逆に予測が外れると「本当は主張になる
 * 変異体を黙って落とす」契約違反になるため、有効化は二段階にする:
 *
 *   第一段階（このモジュール）: 評価は従来通り全件実行し、予測と実際の棄却結果を
 *     突き合わせて不一致を集計するだけ（シャドー検査）。テスト契約は不変。
 *   第二段階（未実施）: 下の有効化条件を満たしたら、予測=棄却の変異体の評価を
 *     スキップする。その際も一部を実際に評価するサンプリング検査を残す。
 *
 * 有効化条件（第二段階に進んでよい基準）:
 *   - CI の omission ジョブ（4シャード合計）で、危険な不一致（下記）が
 *     複数回連続して 0 件であること。1回だけの 0 件では、ルール追加や
 *     エンジン更新で現れる形を見逃すため、最低でも main へのマージを挟んで
 *     数回分の実測を蓄積する。
 *   - 危険な不一致が 1 件でも出たら、有効化せず予測器の定義を絞る
 *     （その形を予測対象から外す）か、有効化自体を見送る。
 *   - required マップ（omission-required.json）の生成元スキーマと、エンジンが
 *     同梱するスキーマの版ずれが危険な不一致の主因になり得る。aws-cdk-lib /
 *     エンジンの更新時はマップを再生成し、シャドー実測をやり直す。
 *
 * 予測の定義（predictsRequiredRejection）:
 *   変異体（リソースタイプ T、省略パス p = "A" / "A.B" / "A.0.B" 等）について、
 *   p の親オブジェクト位置のスキーマで、p の末尾セグメントが無条件の `required`
 *   に載っているときだけ「棄却される」と予測する。スキーマ解決は
 *   omission-required.json（enhanced-schemas 由来、出典は同ファイルの source 欄）の
 *   required ツリーを、プロパティ名と配列添字（items）で辿る。
 *
 * 定義域の限界（予測しない＝「通過」と予測する側に倒すもの）:
 *   - 条件付き必須（anyOf/oneOf/allOf の枝の中の required、兄弟プロパティの値に
 *     依存する必須）: マップ生成時に combinator の枝を辿っていないので予測しない。
 *   - スキーマに無いプロパティ、マップに無いリソースタイプ、自由形式マップ
 *     （additionalProperties）の内側、深さ5を超える位置: 予測しない。
 *   - F3003 以外の棄却要因（CFN_LINT/E3048 等）: 対象外。予測=通過でも実際は
 *     棄却される「安全な不一致」として数えるだけ。
 *   したがって予測=棄却は「F3003 が出るはず」という主張であり、それ以外の
 *   棄却で偶然救われた場合は予測としては外れ（imprecise）として別に数える。
 *
 * 不一致の分類:
 *   - 危険（dangerous）: 予測=棄却だが組み込み ERROR/FATAL が出なかった。
 *     有効化すると主張チェックを黙って落とす。うち対象ルールが実際に鳴った
 *     もの（dangerousClaim）は、主張そのものを落としていたことになる。
 *   - 不正確（imprecise）: 予測=棄却で実際も棄却されたが、省略したプロパティに
 *     対する F3003 は出ていなかった（別の棄却要因に救われた）。今は安全でも
 *     スキーマの版ずれ等の兆候なので、有効化判断では危険と同列に扱う。
 *   - 安全（safeMiss）: 予測=通過だが実際は棄却された。有効化しても削減効果が
 *     減るだけ。うち F3003 で棄却されたもの（safeMissF3003）は予測器の取りこぼし。
 */
import * as fs from 'fs';
import * as path from 'path';

/** required ツリーのノード。r: この位置で無条件に必須のプロパティ名、p: 子プロパティ、i: 配列要素。 */
export interface RequiredNode {
  readonly r?: readonly string[];
  readonly p?: Readonly<Record<string, RequiredNode>>;
  readonly i?: RequiredNode;
}

export type RequiredSchemas = Readonly<Record<string, RequiredNode>>;

let cached: RequiredSchemas | undefined;

/** scripts/omission-required.json（生成物、出典は同ファイルの source 欄）を読み込む。 */
export function loadRequiredSchemas(): RequiredSchemas {
  if (!cached) {
    const file = path.join(__dirname, 'omission-required.json');
    cached = (JSON.parse(fs.readFileSync(file, 'utf8')) as { schemas: RequiredSchemas }).schemas;
  }
  return cached;
}

/**
 * 省略パス p の末尾が、親位置のスキーマで無条件 required なら true（＝F3003 で
 * 棄却されると予測）。解決できない位置はすべて false（通過と予測）に倒す。
 */
export function predictsRequiredRejection(schemas: RequiredSchemas, type: string, p: string): boolean {
  let node: RequiredNode | undefined = schemas[type];
  if (!node) return false;
  const segs = p.split('.');
  for (const seg of segs.slice(0, -1)) {
    node = /^\d+$/.test(seg) ? node.i : node.p?.[seg];
    if (!node) return false;
  }
  return node.r?.includes(segs[segs.length - 1]) ?? false;
}

/** シャドー検査の集計。omissionClaims が評価のたびに 1 件ずつ記録する。 */
export interface ShadowTally {
  evaluated: number;
  predictedReject: number;
  /** 予測=棄却、実際も棄却、F3003 も出た（予測どおり） */
  agreeReject: number;
  /** 予測=棄却、実際も棄却だが省略プロパティへの F3003 は無い（別の要因に救われた） */
  imprecise: number;
  impreciseExamples: string[];
  /** 予測=棄却だが組み込みが静かだった（有効化すると主張チェックを落とす） */
  dangerous: number;
  dangerousExamples: string[];
  /** dangerous のうち対象ルールが実際に鳴ったもの（主張そのものを落としていた） */
  dangerousClaim: number;
  dangerousClaimExamples: string[];
  /** 予測=通過だが実際は棄却された（削減効果が減るだけ） */
  safeMiss: number;
  /** safeMiss のうち F3003 で棄却されたもの（予測器の取りこぼし） */
  safeMissF3003: number;
  safeMissF3003Examples: string[];
  /** 予測=通過、実際も組み込みは静か（予測どおり） */
  agreePass: number;
  /** 予測器自体の所要時間（ms）。シャドー検査のオーバーヘッド実測用 */
  predictMs: number;
}

export function newShadowTally(): ShadowTally {
  return {
    evaluated: 0,
    predictedReject: 0,
    agreeReject: 0,
    imprecise: 0,
    impreciseExamples: [],
    dangerous: 0,
    dangerousExamples: [],
    dangerousClaim: 0,
    dangerousClaimExamples: [],
    safeMiss: 0,
    safeMissF3003: 0,
    safeMissF3003Examples: [],
    agreePass: 0,
    predictMs: 0,
  };
}

const EXAMPLE_CAP = 50;
const pushExample = (list: string[], example: string) => {
  if (list.length < EXAMPLE_CAP) list.push(example);
};

/**
 * 評価 1 件分の突き合わせを記録する。
 * rejected: 組み込み ERROR/FATAL が出た（主張になり得ない）。
 * f3003OnOmitted: 省略したプロパティに対する F3003 が対象リソースに出た。
 * ruleFired: 対象ルールが鳴った（rejected でない場合のみ主張になる）。
 */
export function recordShadow(
  tally: ShadowTally,
  example: string,
  predictedReject: boolean,
  rejected: boolean,
  f3003OnOmitted: boolean,
  ruleFired: boolean,
): void {
  tally.evaluated++;
  if (predictedReject) {
    tally.predictedReject++;
    if (!rejected) {
      tally.dangerous++;
      pushExample(tally.dangerousExamples, example);
      if (ruleFired) {
        tally.dangerousClaim++;
        pushExample(tally.dangerousClaimExamples, example);
      }
    } else if (f3003OnOmitted) {
      tally.agreeReject++;
    } else {
      tally.imprecise++;
      pushExample(tally.impreciseExamples, example);
    }
  } else if (rejected) {
    tally.safeMiss++;
    if (f3003OnOmitted) {
      tally.safeMissF3003++;
      pushExample(tally.safeMissF3003Examples, example);
    }
  } else {
    tally.agreePass++;
  }
}

/** ジョブサマリ／ログ用の Markdown 要約。削減効果の試算は比率ベースで示す。 */
export function shadowSummary(tally: ShadowTally, label: string): string {
  const pct = (n: number) => (tally.evaluated ? `${((100 * n) / tally.evaluated).toFixed(1)}%` : '-');
  const lines = [
    `### omission prefilter shadow (${label})`,
    '',
    `- evaluated: ${tally.evaluated} (every mutant still evaluated; shadow only, nothing skipped)`,
    `- predicted reject (schema-required omission): ${tally.predictedReject} (${pct(tally.predictedReject)} of evaluations)`,
    `- agree reject (F3003 as predicted): ${tally.agreeReject}`,
    `- imprecise (rejected, but not by F3003 on the omitted property): ${tally.imprecise}`,
    `- **dangerous (predicted reject, built-in quiet): ${tally.dangerous}** (of which the rule actually fired: ${tally.dangerousClaim})`,
    `- safe miss (predicted pass, actually rejected): ${tally.safeMiss} (of which by F3003, i.e. predictor gaps: ${tally.safeMissF3003})`,
    `- agree pass: ${tally.agreePass}`,
    `- predictor time: ${tally.predictMs.toFixed(1)}ms total`,
    `- if enabled, evaluation count would drop by ${pct(tally.predictedReject)} (upper bound on wall-time saving for this shard; engine construction and setup are fixed costs)`,
  ];
  const examples: [string, string[]][] = [
    ['dangerous', tally.dangerousExamples],
    ['dangerousClaim', tally.dangerousClaimExamples],
    ['imprecise', tally.impreciseExamples],
    ['safeMissF3003', tally.safeMissF3003Examples],
  ];
  for (const [name, list] of examples) {
    if (list.length) lines.push(`- ${name} examples: ${list.join('; ')}`);
  }
  return lines.join('\n');
}
