#!/bin/bash
# デプロイ済みスタックのテンプレートを集める（scripts/deployed-sweep.ts の入力）。
#
# CREATE_COMPLETE / UPDATE_COMPLETE / IMPORT_COMPLETE のスタックは、そのテンプレートでデプロイが通った証拠。
# 全ルールを掛けて ERROR が出れば、ほぼ誤検知の候補になる。読み取り（ListStacks / DescribeStacks / GetTemplate）だけで、
# AWS には何も作らない。テンプレートは利用者のアカウントのものなので、出力先はリポジトリの外にする。
#
#   bash scripts/fetch-deployed.sh <out-dir> <region> [region ...]     （AWS_PROFILE で読むアカウントを選ぶ）
#
# 出力: <out-dir>/<account>/<region>/<stack>.template.json。パラメータの Default は、スタックに実際に渡された値
# （SSM パラメータ型は ResolvedValue）に置き換える。NoEcho の値は分からないので Default を消す。
# 自前の検証用スタック（cdkpf-*）は fail テンプレートを含むので集めない。
set -euo pipefail
out=${1:?usage: fetch-deployed.sh <out-dir> <region> [region ...]}
shift
[ $# -gt 0 ] || { echo "usage: fetch-deployed.sh <out-dir> <region> [region ...]" >&2; exit 2; }
account=$(aws sts get-caller-identity --query Account --output text)
here=$(cd "$(dirname "$0")" && pwd)
for region in "$@"; do
  dir="$out/$account/$region"
  mkdir -p "$dir"
  aws cloudformation list-stacks --region "$region" \
    --stack-status-filter CREATE_COMPLETE UPDATE_COMPLETE IMPORT_COMPLETE \
    --query 'StackSummaries[].StackName' --output text | tr '\t' '\n' | grep -v '^cdkpf-' | grep . | while read -r stack; do
    safe=$(printf '%s' "$stack" | tr -c 'A-Za-z0-9._-' '_')
    tpl=$(mktemp)
    params=$(mktemp)
    if ! aws cloudformation get-template --region "$region" --stack-name "$stack" --template-stage Processed \
      --query TemplateBody --output json > "$tpl" 2>/dev/null; then
      aws cloudformation get-template --region "$region" --stack-name "$stack" --query TemplateBody --output json > "$tpl"
    fi
    aws cloudformation describe-stacks --region "$region" --stack-name "$stack" --query 'Stacks[0].Parameters' --output json > "$params"
    if python3 -I "$here/fetch-deployed-normalize.py" "$tpl" "$params" > "$dir/$safe.template.json"; then
      echo "$account $region $stack"
    else
      rm -f "$dir/$safe.template.json"
      echo "skip (unreadable template): $account $region $stack" >&2
    fi
    rm -f "$tpl" "$params"
  done
done
