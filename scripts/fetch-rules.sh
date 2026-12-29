#!/usr/bin/env bash
# rules.lock.json に書いた commit の共通ルールを .rules/ に取り出し、1 つのファイル .rules/dist/rules.json に束ねる。
# 同じ commit の束がもうあれば何もしない（オフラインでも build できる）。
# CDKPF_RULES_DIR=<手元の aws-preflight-rules> を渡すと、固定した commit ではなくそのフォルダの束を使う
# （手元で直したルールを試すとき。先にそちらで npm run bundle）。
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -n "${CDKPF_RULES_DIR:-}" ]; then
  mkdir -p .rules/dist
  cp "$CDKPF_RULES_DIR/dist/rules.json" .rules/dist/rules.json
  rm -rf .rules/model && cp -r "$CDKPF_RULES_DIR/model" .rules/model
  rm -f .rules/dist/commit
  exit 0
fi

read -r repository commit < <(node -p 'const l = require("./rules.lock.json"); `${l.repository} ${l.commit}`')
[ "$(cat .rules/dist/commit 2>/dev/null)" = "$commit" ] && [ -s .rules/dist/rules.json ] && exit 0

rm -rf .rules
git init -q .rules
for i in 1 2 3; do
  git -C .rules fetch -q --depth=1 "$repository" "$commit" && break
  [ "$i" = 3 ] && { echo "could not fetch $commit of $repository"; exit 1; }
  sleep $((i * 5))
done
git -C .rules checkout -q FETCH_HEAD
# 束を作る側の検証（ファイルの過不足、名前の衝突など）もここで通る。依存は yaml だけで、このリポジトリのものを使う
ts-node --transpile-only --project test/tsconfig.json .rules/scripts/bundle.ts
echo "$commit" > .rules/dist/commit
