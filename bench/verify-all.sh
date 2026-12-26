#!/bin/bash
# 月次オーケストレータ: 1 サービスの全ルールを fail-only で実機検証し、
# 結果を bench/out/<spec>.jsonl に 1 ルール 1 行で集計する。
# 使い方: bash bench/verify-all.sh <service>[.<i>of<n>]
# exit: 0=全 OK / 2=BROKEN あり（制約ドリフト疑い） / 4=INCONCLUSIVE のみ
#
# シャード指定は 1 サービスが認証の有効期限（role-duration-seconds 4h）や
# timeout-minutes に収まらないときに使う。**ジョブ内は逐次のまま**で、分割は
# ジョブを増やす方向にだけ効く（同時 VPC 数を max-parallel より増やさないため）。
set -u
cd "$(dirname "$0")/.."
SPEC="${1:?usage: verify-all.sh <service>[.<i>of<n>]}"
SVC="${SPEC%%.*}"
SHARD=1 SHARDS=1
case "$SPEC" in
  *.*of*) SHARD="${SPEC##*.}"; SHARDS="${SHARD##*of}"; SHARD="${SHARD%%of*}" ;;
esac
[ -d "rules/$SVC" ] || { echo "service not found: $SVC"; exit 1; }
# 手で動かしたときは全体を 1 度包む。月次は CDKPF_GUARD=0 で呼び、並列のシャードが全部終わってから report ジョブが照合する
[ "${CDKPF_GUARD:-1}" = 0 ] || exec bash bench/guard.sh -- bash bench/verify-all.sh "$@"
export CDKPF_GUARD=0
mkdir -p bench/out
OUT="bench/out/$SPEC.jsonl"
: > "$OUT"

emit() { # rule status region detail
  python3 -c 'import json,sys; print(json.dumps({"rule":sys.argv[1],"service":sys.argv[2],"status":sys.argv[3],"region":sys.argv[4],"detail":sys.argv[5]}))' \
    "$1" "$SVC" "$2" "$3" "$4" >> "$OUT"
}

# CDKPF_RULES（空白かカンマ区切りのルール id）があれば、そのルールだけを回す（直したルールの再検証用）。
# 外したルールは行を出さない。report.sh も同じ変数で「結果の無いルール」の数え方を絞る
RULES=" ${CDKPF_RULES//,/ } "
overall=0
i=0
for d in rules/"$SVC"/*/; do
  rule=$(basename "$d")
  if [ -n "${CDKPF_RULES:-}" ]; then
    case "$RULES" in *" $rule "*) ;; *) continue ;; esac
  fi
  # シャードは名前順のラウンドロビンで割る。連番ブロックで割ると、名前が近い
  # （= だいたい重さも近い）ルールが同じシャードに固まって偏る
  i=$((i + 1))
  [ "$((i % SHARDS))" -eq "$((SHARD % SHARDS))" ] || continue
  method=$(grep -E '^\s*method:' "$d/meta.yaml" | awk '{print $2}')
  case "$method" in
    real-deploy|research-case) ;;
    *) emit "$rule" SKIPPED - "repro.method=$method"; continue ;;
  esac
  # meta.monthlySkip: 月次アカウントに無い機能が要るルール（#429）。理由つきで SKIPPED にする
  skip=$(sed -nE 's/^monthlySkip:[[:space:]]*"(.*)"[[:space:]]*$/\1/p' "$d/meta.yaml")
  if [ -n "$skip" ]; then emit "$rule" SKIPPED - "monthlySkip: $skip"; continue; fi
  region=$(grep -E '^benchRegion:' "$d/meta.yaml" | awk '{print $2}')
  region="${region:-ap-northeast-1}"

  # 本体の fail テンプレートと、分岐ごとの fail.<name>.template.json（AGENTS.md "Branch sweep"）。
  # 分岐は 1 行ずつ <rule-id>:fail.<name> として出す。どれか 1 つが BROKEN ならその分岐の制約が動いた。
  for variant in "" $(ls "$d/templates" | sed -nE 's/^fail\.([a-z][a-z0-9-]*)\.template\.json$/\1/p'); do
    id="$rule${variant:+:fail.$variant}"
    log="bench/logs/$rule${variant:+-$variant}.log"
    CDKPF_FAIL_VARIANT="$variant" CDKPF_REGION="$region" bash bench/verify-rule.sh "$rule" --fail-only
    rc=$?
    left=""
    if [ "$rc" -eq 4 ]; then # 判定不能は 1 回だけリトライ（throttle 等の一過性を吸収）
      # リトライはログを空にして書き直すので、1 回目に残したリソースの行をここで拾っておく
      left=$(grep -E '^LEFTOVER:' "$log" | tr '\n' ' ')
      echo "retrying $id after INCONCLUSIVE"
      CDKPF_FAIL_VARIANT="$variant" CDKPF_REGION="$region" bash bench/verify-rule.sh "$rule" --fail-only
      rc=$?
    fi

    detail="$left$(grep -E '^(fail: reason=|!!|LEFTOVER:)' "$log" | tail -3 | tr '\n' ' ')"
    case "$rc" in
      0) emit "$id" OK "$region" "$detail" ;;
      2) emit "$id" BROKEN "$region" "$detail"; overall=2 ;;
      *) emit "$id" INCONCLUSIVE "$region" "$detail"; [ "$overall" -eq 0 ] && overall=4 ;;
    esac
  done
done

echo "=== $SPEC summary ==="
cat "$OUT"
exit "$overall"
