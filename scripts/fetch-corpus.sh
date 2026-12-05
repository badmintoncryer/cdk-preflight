#!/bin/bash
# corpus-sweep.ts --check の入力を sparse clone する。どちらも integ-runner のスナップショット
# （実際にデプロイしてから書かれるテンプレート）で、ref を固定する。
#   <dir>/aws-cdk                 aws-cdk の統合テスト（framework-integ 約 3,000 枚と alpha モジュール約 840 枚）。
#                                 --check <dir>/aws-cdk/packages
#   <dir>/solutions-constructs    aws-solutions-constructs の統合テスト（約 760 枚、13MB）。
#                                 --check <dir>/solutions-constructs/source/patterns
#   <dir>/constructs/<repo>       integ-runner を使う他のコンストラクトライブラリ（どれも Apache-2.0、計約 90 枚）。
#                                 verifiedpermissions・appflow など aws-cdk に無いサービスを足す。
#                                 --check <dir>/constructs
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

# integ-runner を使う他のコンストラクトライブラリ。ref は 2026-12-05 の HEAD に固定する。
SNAP='/**/*.snapshot/*.template.json'
fetch constructs/open-constructs https://github.com/open-constructs/aws-cdk-library.git 5c1e214b933c550abba3f30d344a346530e99203 "$SNAP"
fetch constructs/generative-ai-cdk-constructs https://github.com/awslabs/generative-ai-cdk-constructs.git 6ce2b95d3ce817dadb77bac4de7d9155847edbb2 "$SNAP"
fetch constructs/cdk-verified-permissions https://github.com/cdklabs/cdk-verified-permissions.git a22a337fab89069ba9552cace4801f6cbd67b654 "$SNAP"
fetch constructs/cdk-appflow https://github.com/cdklabs/cdk-appflow.git 742c21431db2a2ab0dbbe4864e68c32632b85784 "$SNAP"
fetch constructs/cdk-ecr-deployment https://github.com/cdklabs/cdk-ecr-deployment.git aeacc8a45fe44b51de70b2a6b84b59e162c368e8 "$SNAP"
fetch constructs/cdk-stacksets https://github.com/cdklabs/cdk-stacksets.git ede8441c1130172b7e716d2346885dc0359d5496 "$SNAP"
fetch constructs/cdk-ecs-codedeploy https://github.com/cdklabs/cdk-ecs-codedeploy.git 4cc3ec4595be38ba1a5addae449a3f819a2998d1 "$SNAP"
fetch constructs/cdk-enterprise-iac https://github.com/cdklabs/cdk-enterprise-iac.git 7e0cafb1dbc33190991a416422a6c61701e1192a "$SNAP"
