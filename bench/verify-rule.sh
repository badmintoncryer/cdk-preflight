#!/bin/bash
# 実機再現ゲート: ルールの fail テンプレートが実際にデプロイ失敗し、
# pass テンプレートがデプロイ成功することを AWS 実環境で確認する。
# 使い方: bash bench/verify-rule.sh <rule-id> [--fail-only]
# 分岐ごとの fail テンプレート: CDKPF_FAIL_VARIANT=<name> で templates/fail.<name>.template.json を
# meta.yaml の repro.expect-<name> と照合する（pass は出さない。本体の実行が測る）。
# リージョン: CDKPF_REGION > meta.yaml の benchRegion > ap-northeast-1
# exit: 0=verified / 2=BROKEN(fail が通った=制約ドリフト疑い)
#       3=pass 不成立（デプロイはされたが CREATE_COMPLETE 以外で終わった）/ 4=INCONCLUSIVE(判定不能)
#       5=判定とは別に、作ったものがアカウントに残っている（手で動かしたときだけ。LEFTOVER 行を見る）
# スタックは cdkpf-* 命名で作成し、必ず削除する。コストはほぼ失敗スタックだけだが、足場に時間課金の
# リソース（EKS クラスターなど）を持つフィクスチャは、消し損ねがそのまま課金になる（#372）。
# 手で動かすと guard.sh に包まれ、スタックの外に残ったもの（ルートボリューム、ロググループ、作りかけの API）も
# 前後の一覧で見つけて消す。月次（verify-all.sh）は CDKPF_GUARD=0 で外し、全体を 1 度だけ照合する。
set -u
cd "$(dirname "$0")/.."
RULE="${1:?usage: verify-rule.sh <rule-id> [--fail-only]}"
FAIL_ONLY="${2:-}"
DIR=$(find "${CDKPF_RULES_DIR:-rules}" -maxdepth 2 -type d -name "$RULE" | head -1) # 差し替えは自己テスト用
[ -z "$DIR" ] && { echo "rule not found: $RULE"; exit 1; }
META_REGION=$(grep -E '^benchRegion:' "$DIR/meta.yaml" | awk '{print $2}')
# 1 行 1 型。`[A, B]` も `["A", "B"]` も同じ形にそろえ、比べるときは行ごとの完全一致にする
# （部分一致だと足場の AWS::Cognito::UserPool が対象型 UserPoolClient の一部に見え、
# 足場のクォータ超過が verified になった）。
RTYPES=$(sed -nE 's/^resourceTypes:[[:space:]]*\[(.*)\][[:space:]]*$/\1/p' "$DIR/meta.yaml" | tr -d '" \t' | tr ',' '\n')
REGION="${CDKPF_REGION:-${META_REGION:-ap-northeast-1}}"
# repro.expect: fail の拒否文が逐語で含むべき断片（#264）。bundle-rules が 1 行のダブルクォート
# 文字列（" と \ を含まない）に縛っているので、YAML パーサの無い月次ランナーでも sed で読める。
EXPECT=$(sed -nE 's/^[[:space:]]+expect:[[:space:]]*"(.*)"[[:space:]]*$/\1/p' "$DIR/meta.yaml" | head -1)
VARIANT="${CDKPF_FAIL_VARIANT:-}"
FAIL_TPL="$DIR/templates/fail.template.json"
FSUFFIX=
if [ -n "$VARIANT" ]; then
  [[ "$VARIANT" =~ ^[a-z][a-z0-9-]*$ ]] || { echo "bad fail variant: $VARIANT"; exit 1; }
  FAIL_TPL="$DIR/templates/fail.$VARIANT.template.json"
  [ -f "$FAIL_TPL" ] || { echo "no fail variant: $FAIL_TPL"; exit 1; }
  EXPECT=$(sed -nE "s/^[[:space:]]+expect-$VARIANT:[[:space:]]*\"(.*)\"[[:space:]]*\$/\\1/p" "$DIR/meta.yaml" | head -1)
  FSUFFIX="-$VARIANT"
  FAIL_ONLY=--fail-only
fi
if [ "${CDKPF_GUARD:-1}" != 0 ]; then
  guard=(--region "$REGION" --template "$FAIL_TPL")
  [ "$FAIL_ONLY" = --fail-only ] || guard+=(--template "$DIR/templates/pass.template.json")
  exec bash bench/guard.sh "${guard[@]}" -- bash bench/verify-rule.sh "$@"
fi
mkdir -p bench/logs
LOG="bench/logs/$RULE$FSUFFIX.log"
: > "$LOG"
ERRF=$(mktemp)
LOCAL_TPL=$(mktemp)
trap 'rm -f "$ERRF" "$LOCAL_TPL" "$LOCAL_TPL.eb" "$LOCAL_TPL.rds"' EXIT

. bench/billed-types.sh
POLL_BUDGET_SECONDS=${CDKPF_POLL_BUDGET:-3600}

# aws CLI が非ゼロで返ったからといってスタックが無いとは限らない。スロットリングも
# 瞬断も期限切れの認証も同じ「非ゼロ」で、それを GONE に潰すと進行中のスタックを
# 消しにかかる（2026-09-22、4 並列で回していて pf-servicediscovery-* の 2 本が
# 進行中なのに GONE と報告され、cleanup が作成途中で消して証拠が消えた。片方は
# 直後の reason_of が理由を拾えていて、スタックが在ることが自分のログで裏取りできた）。
# 「無い」と言い切れるのは ValidationError がそう名指ししたときだけ。
stack_status() { # <stack> -> STATUS か GONE を stdout。読めなければ UNREADABLE と rc 1
  local st rc
  st=$(aws cloudformation describe-stacks --stack-name "$1" --region "$REGION" \
    --query "Stacks[0].StackStatus" --output text 2>"$ERRF")
  rc=$?
  # stderr は混ぜない: rc 0 でも警告が出ることがあり、混ぜると status に化けて
  # 終端判定をすり抜ける。
  [ "$rc" -eq 0 ] && { echo "$st"; return 0; }
  grep -qE 'ValidationError.*does not exist' "$ERRF" && { echo GONE; return 0; }
  cat "$ERRF" >> "$LOG"
  echo UNREADABLE
  return 1
}

poll_terminal() { # stack -> echo final status
  local stack=$1
  # 60 分。ElastiCache / MemoryDB のクラスタは作成にも削除にも 10-25 分かかるので 15 分では足りず
  # （2026-09-06 実測）、MSK の Provisioned クラスタは最小構成（kafka.t3.small × 2）でも
  # CREATE_COMPLETE まで 31m34s かかった（2026-09-13 実測）。
  # 予算は回数ではなく実時間で切る。1 周は sleep 10 に describe-stacks の往復が乗って実測 11 秒あり、
  # 旧実装の「180 回」は名目 30 分に対して実際は約 33 分だった。回数指定は API のレイテンシで
  # 予算がずれるうえ、ずれる方向がコメントと逆（名目より長い）なので当てにできない。
  local deadline=$(( $(date +%s) + POLL_BUDGET_SECONDS ))
  local unreadable=0 st
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if st=$(stack_status "$stack"); then
      unreadable=0
      case "$st" in
        CREATE_COMPLETE|CREATE_FAILED|ROLLBACK_COMPLETE|ROLLBACK_FAILED|GONE) echo "$st"; return ;;
      esac
    else
      # 読めないのはたいてい一過性なので、間隔を伸ばしながら数回だけ粘る。
      unreadable=$(( unreadable + 1 ))
      [ "$unreadable" -ge 5 ] && { echo UNREADABLE; return; }
      sleep $(( unreadable * 10 ))
      continue
    fi
    sleep 10
  done
  echo TIMEOUT
}

# イベント側も同じ落とし穴で、しかもこちらのほうが高くつく。読めなかったのか該当イベントが
# 無いのかが空文字に潰れると、下の足場ガードが無言で no-op になり、足場が倒れただけの
# ロールバックがそのまま "OK: verified" になる（= 嘘の証拠が meta.yaml に焼き付く）。
# 読めなかったことは戻り値で伝え、呼び出し側で判定を降りる。
# --output text は使わない。CLI は text のときだけクエリをページ（100 件）ごとに当てるので、イベントが
# 100 件を超えるスタックでは [-1] がページの数だけ答えを返し、どのページにも理由が無いと "None" が
# 複数行並んで 1 つの "None" と見分けられなくなる。json は全ページをまとめてから当てる（2026-09-27
# 実測、aws-cli 2.34: 116 件のスタックで length(StackEvents) が text は 100 と 16、json は 116）。
events_query() { # <stack> <jmespath> -> 値を stdout（null は None）。読めなければ rc 1
  local v
  v=$(aws cloudformation describe-stack-events --stack-name "$1" --region "$REGION" \
    --query "$2" --output json 2>"$ERRF")
  [ $? -eq 0 ] || { cat "$ERRF" >> "$LOG"; return 1; }
  python3 -c 'import json, sys; v = json.load(sys.stdin); print("None" if v is None else v)' <<<"$v"
}

# 最初に倒れたリソース。スタック自身の行は LogicalResourceId（= スタック名）で外す。ResourceType で
# 外していた頃は入れ子スタック（AWS::CloudFormation::Stack）の本物の失敗まで消え、隣のリソースの
# 巻き添えの "Resource creation cancelled" を理由として拾って verified にしていた（#264）。
root_failure() { echo "ResourceStatus=='CREATE_FAILED' && LogicalResourceId!='$1' && ResourceStatusReason!='Resource creation cancelled'"; }

# 理由を探す順: 最初に倒れたリソース → スタック自身の CREATE_FAILED（早期検証の失敗はここにしか
# 出ない）→ スタック自身の ROLLBACK_IN_PROGRESS（Outputs の Export のようにリソースに紐づかない
# 失敗は、既定のロールバックだとここにしか載らない。まとめ文は外す）。2026-09-26 に dev の実イベント
# 3,110 スタックで確かめた: 3 段目まで要るのは 3 本、2 段目で止まるのは 52 本。
reason_of() {
  local q r
  for q in "$(root_failure "$1")" "ResourceStatus=='CREATE_FAILED' && LogicalResourceId=='$1'" \
    "ResourceStatus=='ROLLBACK_IN_PROGRESS' && LogicalResourceId=='$1' && !starts_with(ResourceStatusReason || '', 'The following resource(s) failed to create')"; do
    r=$(events_query "$1" "StackEvents[?$q]|[-1].ResourceStatusReason") || return 1
    [ -n "$r" ] && [ "$r" != "None" ] && { echo "$r"; return 0; }
  done
  echo "$r"
}

failed_type() { events_query "$1" "StackEvents[?$(root_failure "$1")]|[-1].ResourceType"; }

# CloudFormation のプロパティ検証（作成前の早期検証）は 2026-10 から、スタックイベントには
# "Validation failed with N error(s). Call DescribeEvents to retrieve the full list of issues ..." としか
# 書かなくなった。以前は同じ行が "Properties validation failed for resource X with message: #/..." で
# 中身まで名指ししていたので、repro.expect はその中身を引いている（2026-11 の月次で aps / codebuild /
# kinesisanalytics / route53 の 6 本がこれで INCONCLUSIVE）。中身は DescribeEvents の VALIDATION_ERROR に
# しか無いので、まとめ文のときだけ引いて理由の後ろにつなぐ。読めなければまとめ文のまま返す
# （expect と照合できず INCONCLUSIVE に倒れるので、嘘の verified にはならない）。
# 2 行目に、最初に名指しされたリソースの型を返す（足場ガード用。無ければ None）。
validation_details() { # <stack> -> "<詳細>\n<型>" を stdout。読めなければ rc 1
  local v
  v=$(aws cloudformation describe-events --stack-name "$1" --region "$REGION" \
    --filters FailedEvents=true --output json 2>"$ERRF") || { cat "$ERRF" >> "$LOG"; return 1; }
  python3 -c '
import json, sys
evs = [e for e in json.load(sys.stdin).get("OperationEvents") or [] if e.get("EventType") == "VALIDATION_ERROR"]
if not evs:
    sys.exit(1)
parts = []
for e in evs:
    where = " ".join(x for x in (e.get("LogicalResourceId"), e.get("ValidationPath")) if x)
    name = e.get("ValidationName") or "validation"
    parts.append((name + " " + where + ": " + (e.get("ValidationStatusReason") or "")).strip())
print(" / ".join(parts))
print(evs[0].get("ResourceType") or "None")
' <<<"$v"
}

# フィクスチャは検査対象の周りに足場（VPC、ロール、バケット）を建てる。足場のほうが
# 倒れた場合 — アカウントのクォータ、前回の消し残り、スロットリング — でもスタックは
# ROLLBACK_COMPLETE で終わるので、そのままだと「制約を再現した」と読めてしまい、
# 嘘の証拠が meta.yaml に焼き付く（2026-09-12、VPC のクォータで計算環境のルール 6 本が
# verified に見えた）。判定するのは「倒れたのがルールの対象型」か「上限系の文面ではない」
# ときだけにする。メッセージだけで見分けようとすると誤検出する: 名前の一意性を見る
# ルールは "already exists" が、ロールのアカウントを見るルールは "is not authorized" が
# 本物の証拠になる。文面の側は CloudFormation が空白なしの HandlerErrorCode: AlreadyExists でも
# 同じことを言うので両方拾う（2026-09-22、足場の HttpNamespace の衝突が素通りして verified になった）。
# クォータ系の文面を INCONCLUSIVE にするのは Rego ルールの証拠としてだけ。クォータ超過を
# 「当てる」側（checkQuotas）の証明は bench/verify-quota.sh が別に持つ（AGENTS.md 原則 7）。
scaffolding_failure() { # <失敗したリソース型> <理由> -> 足場の失敗なら 0
  local ftype=$1 reason=$2
  # 制約が別の型のリソースで発火することもある（2026-10、elbv2 tg-single-load-balancer は Listener が
  # "cannot be associated with more than one load balancer ... HandlerErrorCode: ServiceLimitExceeded" で倒れた）
  [ -n "$EXPECT" ] && grep -qF -- "$EXPECT" <<<"$reason" && return 1
  # スロットリングは、どの型で倒れても、スタックごと倒れても制約の証拠にならない（並列の月次で起きる）。
  # 型の判定より先に見るのはそのため。ThrottlingBurstLimit のようなプロパティ名には当てない
  grep -qE 'Rate exceeded|ThrottlingException|TooManyRequestsException|Status Code: 429' <<<"$reason" && return 0
  case "$ftype" in "" | None) return 1 ;; esac
  grep -qxF -- "$ftype" <<<"$RTYPES" && return 1
  grep -qiE 'maximum number of|LimitExceeded|limit exceeded|quota|Rate exceeded|Throttl|already ?exists' <<<"$reason"
}


cleanup() { # 無人運用前提: DELETE_FAILED で固着したら retain 削除まで自動で撃つ
  local stack=$1 st
  if st=$(stack_status "$stack"); then
    [ "$st" = GONE ] && return 0
  else
    # 状態が読めないだけで「消し終わった」ことにすると、課金物を黙って置き去りにする。
    # 在るか分からないときは消しにいく（無いスタックへの delete-stack は無害）。
    echo "cleanup: $stack ($REGION) status unreadable, deleting anyway" >> "$LOG"
  fi
  local wait_s
  for wait_s in "" ${CDKPF_RECLAIM_BACKOFF-60 120 240 480}; do
    if [ -n "$wait_s" ]; then
      # 待てば消える DELETE_FAILED（EKS クラスターの更新中、ENI の解放待ちの VPC）だけ、間隔を伸ばして撃ち直す（#372）
      aws cloudformation describe-stack-resources --stack-name "$stack" --region "$REGION" \
        --query "StackResources[?ResourceStatus=='DELETE_FAILED'].ResourceStatusReason" --output text 2>>"$LOG" |
        grep -qiE 'update in progress|ResourceInUse|has dependencies|DependencyViolation|currently in use' || break
      echo "cleanup: $stack ($REGION) transient DELETE_FAILED, retrying in ${wait_s}s" >> "$LOG"
      sleep "$wait_s"
    fi
    aws cloudformation delete-stack --stack-name "$stack" --region "$REGION" >>"$LOG" 2>&1
    aws cloudformation wait stack-delete-complete --stack-name "$stack" --region "$REGION" >>"$LOG" 2>&1 && return 0
    # wait が落ちた理由は DELETE_FAILED とは限らない（throttle でも落ちる）。LEFTOVER は
    # 消し残りの索引として読むものなので、消えているなら黙って抜ける。
    [ "$(stack_status "$stack")" = GONE ] && return 0
  done
  local ids billed
  ids=$(aws cloudformation describe-stack-resources --stack-name "$stack" --region "$REGION" \
    --query "StackResources[?ResourceStatus=='DELETE_FAILED'].LogicalResourceId" --output text 2>>"$LOG")
  if [ -z "$ids" ] || [ "$ids" = "None" ]; then
    echo "LEFTOVER: $stack ($REGION) delete did not complete" | tee -a "$LOG"
    return 0
  fi
  # 作られなかったリソース（CREATE_COMPLETE も物理 ID も一度も無い）は、retain しても何も残らない。
  # ロールバックで消そうとして NotFound になり DELETE_FAILED になるだけなので、LEFTOVER と言わない
  # （2026-12 の月次で LEFTOVER 49 件のほとんどがこれで、実物は 1 つも残っていなかった）。
  # 4xx で倒れても実物が残る型はある: AppSync の API と Redshift Serverless の名前空間は、作ったあとに足す設定が
  # 拒否されて倒れる。その実物は CloudFormation から見えないので、ここではなく leftovers.py の前後比較が拾う。
  local id n r real="" ghost=""
  for id in $ids; do
    # 作られなかった = CREATE_COMPLETE が無く、作成がサービスの 4xx（入力の拒否）で倒れた。物理 ID は
    # テンプレートの名前がそのまま載ることがあるので見ない。安定化待ちで倒れた（実物が残りうる）ものは数えない
    n=$(events_query "$stack" "length(StackEvents[?LogicalResourceId=='$id' && ResourceStatus=='CREATE_COMPLETE'])") || n=1
    r=$(events_query "$stack" "StackEvents[?LogicalResourceId=='$id' && ResourceStatus=='CREATE_FAILED']|[0].ResourceStatusReason") || r=None
    if [ "$n" = 0 ] && grep -qE 'Status Code: 4[0-9][0-9]|HandlerErrorCode: (InvalidRequest|AlreadyExists)' <<<"$r"; then
      ghost="$ghost $id"
    else
      real="$real $id"
    fi
  done
  # 時間課金のリソースを retain で切り離すと、スタックは消えて課金物だけが孤児で残り、cdkpf-* の
  # 一覧からも辿れなくなる（#372）。スタックごと残して LEFTOVER で人に渡す。作られなかったもの（上の ghost）は
  # 型が課金物でも何も残っていないので数えない（名前の検証で倒れた EKS クラスターは、ロールバックの
  # DeleteCluster も同じ名前の検証で倒れて DELETE_FAILED になる。2026-12-10 に pf-eks-cluster-name-charset で実測）
  local rid rtype
  billed=""
  for rid in $real; do
    rtype=$(aws cloudformation describe-stack-resources --stack-name "$stack" --region "$REGION" --logical-resource-id "$rid" \
      --query "StackResources[0].ResourceType" --output text 2>>"$LOG")
    grep -qE "$BILLED_TYPES" <<<"$rtype" && billed="$billed$rtype "
  done
  if [ -n "$billed" ]; then
    echo "LEFTOVER: $stack ($REGION) stuck with hourly-billed resources, not retained: $billed" | tee -a "$LOG"
    return 0
  fi
  aws cloudformation delete-stack --stack-name "$stack" --region "$REGION" --retain-resources $ids >>"$LOG" 2>&1
  if aws cloudformation wait stack-delete-complete --stack-name "$stack" --region "$REGION" >>"$LOG" 2>&1; then
    [ -n "$ghost" ] && echo "cleanup: $stack ($REGION) retained resources that were never created:$ghost" >> "$LOG"
    [ -n "$real" ] && echo "LEFTOVER: $stack ($REGION) deleted with retained resources:$real" | tee -a "$LOG"
    return 0
  else
    echo "LEFTOVER: $stack ($REGION) still stuck after retain-delete: $ids" | tee -a "$LOG"
  fi
}

# bench (214794239830) の us-east-1 既定 VPC の ID。「VPC が要るだけなら既定 VPC を使う」方針で、
# elbv2 / msk / servicediscovery / opensearch のフィクスチャがこれを直書きしている。他のアカウント（月次）には
# その ID が無く、制約より先に NotFound で倒れるので、作る直前に自分の既定 VPC の ID へ読み替える。
# サブネットは AZ 名ではなく AZ ID で選ぶ（AZ 名と物理 AZ の対応はアカウントごとに違う）。bench では同じ ID に戻る。
localize() { # <template> -> 作るテンプレートのパス。読み替えに要る値を引けなければ rc 1
  local tpl
  tpl=$(localize_vpc "$1") || return 1
  tpl=$(localize_eb_platform "$tpl") || return 1
  localize_rds "$tpl"
}

# RDS の DBInstance と DBCluster は、DeletionPolicy を書かないとスタックの削除時に手動スナップショットを残す
# （ほかの型の既定は Delete。CloudFormation の DeletionPolicy の説明にある例外）。スナップショットは消すまで課金される
localize_rds() { # <template> -> パス
  grep -qsE '"AWS::RDS::DB(Instance|Cluster)"' "$1" || { echo "$1"; return 0; }
  python3 -c '
import json, sys
t = json.load(open(sys.argv[1]))
for r in t["Resources"].values():
    if r.get("Type") in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
        r.setdefault("DeletionPolicy", "Delete")
json.dump(t, sys.stdout)
' "$1" > "$LOCAL_TPL.rds" && echo "$LOCAL_TPL.rds"
}

localize_vpc() { # <template> -> パス。直書きがあるのに既定 VPC を引けなければ rc 1
  local vpc val pair args
  grep -qsE 'vpc-4331593e|sg-7d699f61|subnet-(2e0a500f|ab11fde7|7f91c820)' "$1" || { echo "$1"; return 0; }
  vpc=$(aws ec2 describe-vpcs --region "$REGION" --filters Name=is-default,Values=true \
    --query 'Vpcs[0].VpcId' --output text 2>>"$LOG")
  case "$vpc" in vpc-*) ;; *) return 1 ;; esac
  args=(-e "s/vpc-4331593e/$vpc/g")
  val=$(aws ec2 describe-security-groups --region "$REGION" \
    --filters Name=vpc-id,Values="$vpc" Name=group-name,Values=default \
    --query 'SecurityGroups[0].GroupId' --output text 2>>"$LOG")
  case "$val" in sg-*) args+=(-e "s/sg-7d699f61/$val/g") ;; *) return 1 ;; esac
  # The three fixture subnets sit in use1-az2/az4/az6. In another region those AZ IDs do not exist
  # (ap-northeast-1 made every such rule INCONCLUSIVE), so there the default subnets are taken in
  # AZ-ID order instead: three distinct AZs either way.
  local -a azs=(use1-az2 use1-az4 use1-az6)
  local i=0
  if [ "$REGION" != us-east-1 ]; then
    read -r -a azs <<<"$(aws ec2 describe-subnets --region "$REGION" --filters Name=vpc-id,Values="$vpc" \
      Name=default-for-az,Values=true --query 'Subnets[].AvailabilityZoneId' --output text 2>>"$LOG" \
      | tr '\t' '\n' | sort -u | head -3 | tr '\n' ' ')"
    [ "${#azs[@]}" -eq 3 ] || return 1
  fi
  for pair in subnet-2e0a500f subnet-ab11fde7 subnet-7f91c820; do
    val=$(aws ec2 describe-subnets --region "$REGION" --filters Name=vpc-id,Values="$vpc" \
      Name=availability-zone-id,Values="${azs[$i]}" Name=default-for-az,Values=true \
      --query 'Subnets[0].SubnetId' --output text 2>>"$LOG")
    case "$val" in subnet-*) args+=(-e "s/$pair/$val/g") ;; *) return 1 ;; esac
    i=$((i + 1))
  done
  sed "${args[@]}" "$1" > "$LOCAL_TPL" && echo "$LOCAL_TPL"
}

# Elastic Beanstalk のプラットフォームは版ごとに引退する。フィクスチャに書いた版（PlatformArn の末尾、
# SolutionStackName の vX.Y.Z）が消えると、制約より先に "No Platform named ... found" で倒れる
# （2026-11 の月次で elasticbeanstalk の 34 本がこれで INCONCLUSIVE。2026-09 に書いた 6.11.9 と 2.23.6 が引退していた）。
# 作る直前に、同じプラットフォーム名の Ready な最新版へ読み替える。名前ごと引退していたら引けずに rc 1。
EB_PLATFORM_PY='
import json, re, sys
ARN = re.compile(r"arn:aws:elasticbeanstalk:[a-z0-9-]*::platform/([^/\"]+)/[0-9.]+")
STACK = re.compile(r"64bit (.+?) v[0-9.]+ running ([^\"]+)")
try:
    src = open(sys.argv[2]).read()
except OSError:
    src = ""  # 作れないテンプレートは create-stack 側が名指しする
if sys.argv[1] == "names":
    names = {m.group(1) for m in ARN.finditer(src)}
    names |= {f"{m.group(2)} running on 64bit {m.group(1)}" for m in STACK.finditer(src)}
    print("\n".join(sorted(names)))
else:
    latest = json.loads(sys.argv[3])
    src = ARN.sub(lambda m: latest[m.group(1)], src)
    def stack(m):
        ver = latest[f"{m.group(2)} running on 64bit {m.group(1)}"].rsplit("/", 1)[1]
        return f"64bit {m.group(1)} v{ver} running {m.group(2)}"
    sys.stdout.write(STACK.sub(stack, src))
'
localize_eb_platform() { # <template> -> パス。版を引けなければ rc 1
  local names name arn filters latest="{}"
  names=$(python3 -c "$EB_PLATFORM_PY" names "$1") || return 1
  [ -z "$names" ] && { echo "$1"; return 0; }
  while IFS= read -r name; do
    # shorthand は Operator== を読めない（"Expected: ',', received: '='"、2026-11-14 の再実行で全滅）ので JSON で渡す
    filters=$(python3 -c 'import json, sys; print(json.dumps([{"Type": "PlatformName", "Operator": "=", "Values": [sys.argv[1]]},
      {"Type": "PlatformStatus", "Operator": "=", "Values": ["Ready"]}]))' "$name")
    arn=$(aws elasticbeanstalk list-platform-versions --region "$REGION" --output json --filters "$filters" 2>>"$LOG" |
      python3 -c '
import json, sys
ps = [p for p in json.load(sys.stdin).get("PlatformSummaryList") or [] if p.get("PlatformVersion")]
if ps:
    print(max(ps, key=lambda p: [int(x) for x in p["PlatformVersion"].split(".")])["PlatformArn"])
') || return 1
    [ -n "$arn" ] || { echo "no Ready Elastic Beanstalk platform named \"$name\" in $REGION" >> "$LOG"; return 1; }
    echo "localize: Elastic Beanstalk platform \"$name\" -> $arn" >> "$LOG"
    latest=$(python3 -c 'import json, sys; d = json.loads(sys.argv[1]); d[sys.argv[2]] = sys.argv[3]; print(json.dumps(d))' "$latest" "$name" "$arn")
  done <<<"$names"
  python3 -c "$EB_PLATFORM_PY" apply "$1" "$latest" > "$LOCAL_TPL.eb" && echo "$LOCAL_TPL.eb"
}

create_stack() { # <stack> <template> <fail|pass> — API レベルで弾かれたら理由を出して INCONCLUSIVE で抜ける
  local out rc msg tpl
  tpl=$(localize "$2") || {
    echo "!! INCONCLUSIVE: the $3 template names bench's default VPC or an Elastic Beanstalk platform, and $REGION here has no default VPC (or subnet) or no Ready version of that platform to stand in for it, or the lookup failed (see $LOG)" | tee -a "$LOG"
    exit 4
  }
  out=$(aws cloudformation create-stack --stack-name "$1" --region "$REGION" \
    --template-body "file://$tpl" \
    --capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND --output text 2>&1)
  rc=$?
  echo "$out" >> "$LOG"
  if [ "$rc" -eq 0 ]; then
    # 途中で殺されても guard.sh が消せるように、作った直後に控える
    [ -n "${CDKPF_STACKS_FILE:-}" ] && grep -oE 'arn:aws[a-z-]*:cloudformation:[^[:space:]"]+' <<<"$out" >> "$CDKPF_STACKS_FILE"
    return 0
  fi
  msg=$(tr '\n' ' ' <<<"$out")
  # 同期拒否は足場が倒れる余地が無いぶん一番強い証拠だが、throttle や認証切れと見分けられるのは
  # repro.expect を名指ししたときだけ（#264）。pass 側の同期拒否はフィクスチャが通らなかっただけ。
  if [ "$3" = fail ] && [ -n "$EXPECT" ] && grep -qF -- "$EXPECT" <<<"$msg"; then
    API_REJECTED=$msg
    return 0
  fi
  # 要約は 1 行に潰して両端を残す: templateBody の長さ超過はエラー文に弾かれたテンプレートが
  # まるごと載って複数行 52KB になり（2026-09-13、pf-batch-sp-share-distribution-max の pass）、
  # 頭だけ見ると型が、末尾だけ見ると "Member must have length less than or equal to 51200" が
  # 落ちる。全文は $LOG にある。
  [ ${#msg} -gt 400 ] && msg="${msg:0:200} […] ${msg: -200}"
  echo "!! INCONCLUSIVE: $3 create-stack API error: $msg" | tee -a "$LOG"
  cleanup "$1"
  exit 4
}

echo "=== $RULE: fail$FSUFFIX template ($REGION) ===" | tee -a "$LOG"
FSTACK="cdkpf-$RULE-fail$FSUFFIX"
API_REJECTED=
create_stack "$FSTACK" "$FAIL_TPL" fail
READ_FAILED=0
if [ -n "$API_REJECTED" ]; then
  FSTATUS=API_REJECTED REASON=$API_REJECTED FTYPE=None
else
  FSTATUS=$(poll_terminal "$FSTACK")
  REASON=$(reason_of "$FSTACK") || READ_FAILED=1
  FTYPE=$(failed_type "$FSTACK") || READ_FAILED=1
  if [ "$READ_FAILED" = 0 ] && [[ "$REASON" == "Validation failed with "* ]] && D=$(validation_details "$FSTACK"); then
    REASON="$REASON [DescribeEvents: ${D%$'\n'*}]"
    [ "$FTYPE" = None ] && FTYPE=${D##*$'\n'}
  fi
  # 違反するリソースが 2 つある fail テンプレートは、CFN が並行に作るのでどちらが先に倒れるかが実行ごとに
  # 変わる（2026-09-28、nfw tls-scopes と glue worker-type が exit 4。期待の文面はどちらも、後から倒れた
  # もう一方のリソースの本物の失敗に出ていた）。先頭でなくても制約の文面で倒れたリソースがあれば、それを理由にする。
  if [ "$READ_FAILED" = 0 ] && [ -n "$EXPECT" ] && ! grep -qF -- "$EXPECT" <<<"$REASON"; then
    q="$(root_failure "$FSTACK") && contains(ResourceStatusReason || '', '${EXPECT//\'/\\\'}')"
    if R=$(events_query "$FSTACK" "StackEvents[?$q]|[-1].ResourceStatusReason") && [ "$R" != None ] &&
      T=$(events_query "$FSTACK" "StackEvents[?$q]|[-1].ResourceType"); then
      echo "fail: first to fail=$REASON" | tee -a "$LOG"
      REASON=$R FTYPE=$T
    fi
  fi
fi
echo "fail: finalStatus=$FSTATUS" | tee -a "$LOG"
echo "fail: reason=$REASON" | tee -a "$LOG"
cleanup "$FSTACK"
if scaffolding_failure "$FTYPE" "$REASON"; then
  echo "!! INCONCLUSIVE: the fixture's $FTYPE failed before the constraint could fire: $REASON" | tee -a "$LOG"
  exit 4
fi
case "$FSTATUS" in
  CREATE_COMPLETE)
    echo "!! BROKEN-EXPECTATION: fail template deployed successfully — the constraint may have drifted" | tee -a "$LOG"
    exit 2 ;;
  UNREADABLE)
    echo "!! INCONCLUSIVE: could not read the fail stack's status — see $LOG" | tee -a "$LOG"
    exit 4 ;;
  GONE|TIMEOUT)
    echo "!! INCONCLUSIVE: fail stack ended $FSTATUS — cannot judge the constraint" | tee -a "$LOG"
    exit 4 ;;
esac
# ここまで来たのはスタックが倒れたとき。倒れた理由が読めないまま先に進むと、足場が倒れた
# だけのロールバックを足場ガードが素通しして verified になる。
if [ "$READ_FAILED" = 1 ]; then
  echo "!! INCONCLUSIVE: could not read the fail stack's events — the scaffolding guard cannot run" | tee -a "$LOG"
  exit 4
fi
# 倒れたことは証拠ではない。理由が読めない、または巻き添えの文しか無いまま OK を出していた
# （2026-09-25 の cloudformation の月次で 21 本中 5 本。#264）。
case "$REASON" in
  "" | None | "Resource creation cancelled" | "The following resource(s) failed to create"*)
    echo "!! INCONCLUSIVE: no reason on the fail stack names why it fell over (got: ${REASON:-empty})" | tee -a "$LOG"
    exit 4 ;;
esac
if [ -n "$EXPECT" ] && ! grep -qF -- "$EXPECT" <<<"$REASON"; then
  echo "!! INCONCLUSIVE: the fail stack fell for a different reason than repro.expect (\"$EXPECT\")" | tee -a "$LOG"
  exit 4
fi

if [ "$FAIL_ONLY" != "--fail-only" ]; then
  echo "=== $RULE: pass template ($REGION) ===" | tee -a "$LOG"
  PSTACK="cdkpf-$RULE-pass"
  create_stack "$PSTACK" "$DIR/templates/pass.template.json" pass
  PSTATUS=$(poll_terminal "$PSTACK")
  PREAD_FAILED=0
  PREASON=$(reason_of "$PSTACK") || PREAD_FAILED=1
  PTYPE=$(failed_type "$PSTACK") || PREAD_FAILED=1
  echo "pass: finalStatus=$PSTATUS" | tee -a "$LOG"
  echo "pass: reason=$PREASON" | tee -a "$LOG"
  cleanup "$PSTACK"
  if scaffolding_failure "$PTYPE" "$PREASON"; then
    echo "!! INCONCLUSIVE: the pass fixture's $PTYPE failed for a reason of its own: $PREASON" | tee -a "$LOG"
    exit 4
  fi
  [ "$PSTATUS" = UNREADABLE ] && { echo "!! INCONCLUSIVE: could not read the pass stack's status — see $LOG" | tee -a "$LOG"; exit 4; }
  if [ "$PSTATUS" != "CREATE_COMPLETE" ]; then
    [ "$PREAD_FAILED" = 1 ] && { echo "!! INCONCLUSIVE: could not read the pass stack's events — cannot tell a dirty fixture from a read error" | tee -a "$LOG"; exit 4; }
    echo "!! pass template failed to deploy — fixture is not clean" | tee -a "$LOG"
    exit 3
  fi
fi

echo "OK: $RULE$FSUFFIX verified (fail=$FSTATUS)" | tee -a "$LOG"
