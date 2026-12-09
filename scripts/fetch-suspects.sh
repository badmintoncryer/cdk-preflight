#!/bin/bash
# 誤検知の「疑い」用コーパス。デプロイされた証拠の無い公開テンプレート（どれも MIT-0）を ref 固定で sparse clone し、
# YAML を scripts/cfn-to-json.ts で <dir>/json/**/*.template.json に直す。corpus-sweep.ts --check の入力ではない
# （鳴ってもそのテンプレートが本当にデプロイできるかは分からない）。手で流して、鳴ったものを 1 件ずつ確かめる:
#   bash scripts/fetch-suspects.sh .suspects
#   npx ts-node --transpile-only --project test/tsconfig.json scripts/corpus-sweep.ts .suspects/json suspects.tsv
#     .suspects/src/cfn-templates        aws-cloudformation-templates（約 300 枚）
#     .suspects/src/cfn-lint             cfn-lint の test/fixtures/templates/good（cfn-lint が通すと決めた形）
#     .suspects/src/serverless-patterns  serverless-patterns の template.yaml と CDK の *.template.json
#     .suspects/src/networkfirewall-cfn / vpc-lattice-blueprints  コーパスに型の無いサービスのサンプル
set -eu
DIR="${1:?usage: fetch-suspects.sh <dir>}"
HERE="$(cd "$(dirname "$0")" && pwd)"

fetch() { # <subdir> <repo url> <ref> <sparse pattern>...
  local d="$DIR/src/$1"
  mkdir -p "$d"
  (
    cd "$d"
    [ -d .git ] || git init -q
    git remote add origin "$2" 2>/dev/null || git remote set-url origin "$2"
    git sparse-checkout set --no-cone "${@:4}"
    git fetch -q --depth 1 --filter=blob:none origin "$3"
    git checkout -q FETCH_HEAD
  )
}

fetch cfn-templates https://github.com/aws-cloudformation/aws-cloudformation-templates.git a0f43bc6d20813052892546f445037cf84c75b54 \
  '/*/**/*.yaml' '/*/**/*.yml' '/*/**/*.json' '!/.github/'
fetch cfn-lint https://github.com/aws-cloudformation/cfn-lint.git 35897452940ad54ac445bf86e0bbc4f9f8e33743 \
  '/test/fixtures/templates/good/**/*.yaml' '/test/fixtures/templates/good/**/*.json'
fetch serverless-patterns https://github.com/aws-samples/serverless-patterns.git 25789f8d600aa5632f87f6ea4cba71ae45fbe93d \
  '**/template.yaml' '**/template.yml' '**/*.template.json' '!**/cdk.out/' '!**/node_modules/'
# 2026-12-07（D2）: コーパスに型が無かったサービスのサンプル。Network Firewall と VPC Lattice（どちらも MIT-0）。
fetch networkfirewall-cfn https://github.com/aws-samples/aws-networkfirewall-cfn-templates.git 87e749031cf91184864de47be54cec92431dfd26 \
  '/**/*.yaml' '/**/*.yml' '/**/*.json'
fetch vpc-lattice-blueprints https://github.com/aws-samples/amazon-vpc-lattice-blueprints.git e02ed932a4485997a03600988122eeb8e2298b78 \
  '/**/*.yaml' '/**/*.yml' '/**/*.json' '!**/node_modules/'

rm -rf "$DIR/json"
npx ts-node --transpile-only --project "$HERE/../test/tsconfig.json" "$HERE/cfn-to-json.ts" "$DIR/src" "$DIR/json"
