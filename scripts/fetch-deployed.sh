#!/bin/bash
# デプロイ済みスタックのテンプレートを集める（scripts/deployed-sweep.ts の入力）。
#
# CREATE_COMPLETE / UPDATE_COMPLETE / IMPORT_COMPLETE のスタックは、そのテンプレートでデプロイが通った証拠。
# UPDATE_ROLLBACK_COMPLETE は集めない: GetTemplate が戻った先と失敗した更新のどちらを返すか、ドキュメントに無く未確認。
# 削除済みのスタックも 90 日間は StackId で読める。--deleted を付けると、削除の直前に上のどれかの状態だったものを足す
# （作成に失敗して消えたスタックは、通った証拠にならないので除く）。
# 全ルールを掛けて ERROR が出れば、ほぼ誤検知の候補になる。読み取り（ListStacks / DescribeStacks / DescribeStackEvents /
# GetTemplate。all のときは DescribeRegions も）だけで、AWS には何も作らない。
# テンプレートは利用者のアカウントのものなので、出力先はリポジトリの外にする。
#
#   bash scripts/fetch-deployed.sh [--deleted] <out-dir> <region|all> [region ...]     （AWS_PROFILE で読むアカウントを選ぶ）
#
# 出力: <out-dir>/<account>/<region>/<stack>.template.json（削除済みは <stack>.deleted-<id>.template.json）。
# パラメータの Default は、スタックに実際に渡された値（SSM パラメータ型は ResolvedValue）に置き換える。
# NoEcho の値は分からないので Default を消す。自前の検証用スタック（cdkpf-*）は fail テンプレートを含むので集めない。
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export AWS_RETRY_MODE=adaptive AWS_MAX_ATTEMPTS=10

# 1 スタック分。xargs から呼ばれる: --one <dir> <region> <stack-id> <stack-name> <status>
if [ "${1:-}" = --one ]; then
  dir=$2 region=$3 id=$4 stack=$5 status=$6
  name=$(printf '%s' "$stack" | tr -c 'A-Za-z0-9._-' '_')
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  if [ "$status" = DELETE_COMPLETE ]; then
    name="$name.deleted-$(printf '%s' "${id##*/}" | cut -c1-8)"
    # イベントは新しい順。スタック自身のイベントのうち、DELETE_* の手前にある最後の状態を見る
    if ! last=$(aws cloudformation describe-stack-events --region "$region" --stack-name "$id" \
      --query "StackEvents[?PhysicalResourceId=='$id'].[ResourceStatus]" --output text 2> "$tmp/err" \
      | awk 'NF && !/^DELETE_/ && !seen { print; seen = 1 }'); then
      echo "skip (events): $region $stack: $(tr '\n' ' ' < "$tmp/err")" >&2
      exit 0
    fi
    case "$last" in
      CREATE_COMPLETE | UPDATE_COMPLETE | IMPORT_COMPLETE) ;;
      *) echo "skip (last state before the delete: ${last:-no events}): $region $stack" >&2; exit 0 ;;
    esac
  fi
  if ! aws cloudformation get-template --region "$region" --stack-name "$id" --template-stage Processed \
      --query TemplateBody --output json > "$tmp/tpl" 2>/dev/null &&
    ! aws cloudformation get-template --region "$region" --stack-name "$id" --query TemplateBody --output json > "$tmp/tpl" 2> "$tmp/err"; then
    echo "skip (GetTemplate): $region $stack: $(tr '\n' ' ' < "$tmp/err")" >&2
    exit 0
  fi
  if ! aws cloudformation describe-stacks --region "$region" --stack-name "$id" --query 'Stacks[0].Parameters' --output json > "$tmp/params" 2> "$tmp/err"; then
    echo "skip (DescribeStacks): $region $stack: $(tr '\n' ' ' < "$tmp/err")" >&2
    exit 0
  fi
  if python3 -I "$here/fetch-deployed-normalize.py" "$tmp/tpl" "$tmp/params" > "$tmp/out" 2>/dev/null; then
    mv "$tmp/out" "$dir/$name.template.json"
    echo "$region $stack $status"
  else
    echo "skip (unreadable template): $region $stack" >&2
  fi
  exit 0
fi

usage='usage: fetch-deployed.sh [--deleted] <out-dir> <region|all> [region ...]'
statuses=(CREATE_COMPLETE UPDATE_COMPLETE IMPORT_COMPLETE)
if [ "${1:-}" = --deleted ]; then statuses+=(DELETE_COMPLETE); shift; fi
[ $# -ge 2 ] || { echo "$usage" >&2; exit 2; }
out=$1
shift
# 環境変数のキーは AWS_PROFILE より優先されるので、プロファイルを選んだときは外す
[ -z "${AWS_PROFILE:-}" ] || unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
account=$(aws sts get-caller-identity --query Account --output text)
if [ "$1" = all ]; then
  # 先に変数に受ける。set -- $(...) は aws が失敗しても 0 で終わり、何も集めないまま成功に見える
  regions=$(aws ec2 describe-regions --region us-east-1 --query 'Regions[].RegionName' --output text)
  # shellcheck disable=SC2086
  set -- $regions
fi
for region in "$@"; do
  dir="$out/$account/$region"
  mkdir -p "$dir"
  # 1 リージョンが読めなくても（SCP で閉じているなど）残りは続ける
  if ! list=$(aws cloudformation list-stacks --region "$region" --stack-status-filter "${statuses[@]}" \
    --query 'StackSummaries[].[StackId,StackName,StackStatus]' --output text); then
    echo "skip (ListStacks): $account $region" >&2
    continue
  fi
  printf '%s\n' "$list" | awk -F'\t' 'NF == 3 && $2 !~ /^cdkpf-/ { print $1; print $2; print $3 }' |
    xargs -r -P 6 -n 3 bash "$here/fetch-deployed.sh" --one "$dir" "$region"
done
