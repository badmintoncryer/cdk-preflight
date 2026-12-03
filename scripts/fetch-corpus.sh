#!/bin/bash
# corpus-sweep.ts --check の入力を sparse clone する。どちらも integ-runner のスナップショット
# （実際にデプロイしてから書かれるテンプレート）で、ref を固定する。
#   <dir>/aws-cdk                 aws-cdk の統合テスト（framework-integ 約 3,000 枚と alpha モジュール約 840 枚）。
#                                 --check <dir>/aws-cdk/packages
#   <dir>/solutions-constructs    aws-solutions-constructs の統合テスト（約 760 枚、13MB）。
#                                 --check <dir>/solutions-constructs/source/patterns
# ref を上げたら、--check の差分を見て rules/_corpus-accepted.txt を直す。
set -eu
DIR="${1:?usage: fetch-corpus.sh <dir>}"
CORPUS_REF="${CORPUS_REF:-726f74dc7cb8104ace30bc1de07c4f7d15bb01be}"
SC_CORPUS_REF="${SC_CORPUS_REF:-7ea9af4a7c215f4155de684ed7ad4a19a38f3fb3}"

fetch() { # <subdir> <repo url> <ref> <sparse pattern>...
  local d="$DIR/$1"
  mkdir -p "$d"
  (
    cd "$d"
    [ -d .git ] || git init -q
    git remote add origin "$2" 2>/dev/null || git remote set-url origin "$2"
    git sparse-checkout set --no-cone "${@:4}"
    git fetch -q --depth 1 --filter=blob:none origin "$3"
    git checkout -q FETCH_HEAD
    echo "$1: $(find . -name '*.template.json' -not -path './.git/*' | wc -l) templates at $3"
  )
}

fetch aws-cdk https://github.com/aws/aws-cdk.git "$CORPUS_REF" \
  '/packages/@aws-cdk-testing/framework-integ/test/**/*.snapshot/*.template.json' \
  '/packages/@aws-cdk/*/test/**/*.snapshot/*.template.json'
fetch solutions-constructs https://github.com/awslabs/aws-solutions-constructs.git "$SC_CORPUS_REF" \
  '/source/patterns/**/*.snapshot/*.template.json'
