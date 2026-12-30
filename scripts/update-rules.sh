#!/usr/bin/env bash
# 共通ルールの main が進んでいたら rules.lock.json をその commit に進め、変わったルールの一覧を $1 に書く。
# 1 行目が PR の題、2 行目が空行、3 行目からが本文。載せる中身が変わらないとき（検証の道具や
# Terraform だけのルールの変更）は何も書かない。
set -euo pipefail
cd "$(dirname "$0")/.."
out="$1"
rm -f "$out"

repository=$(node -p 'require("./rules.lock.json").repository')
before=$(node -p 'require("./rules.lock.json").commit')
after=$(git ls-remote "$repository" refs/heads/main | cut -f1)
[ -n "$after" ] || { echo "could not read main of $repository"; exit 1; }
if [ "$after" = "$before" ]; then echo "already at $before"; exit 0; fi

npx projen bundle-rules
cp src/rules.generated.ts "$RUNNER_TEMP/before.ts"
cp .rules/dist/rules.json "$RUNNER_TEMP/before.json"
cp -r data/api "$RUNNER_TEMP/before-api"
sed -i "s/$before/$after/" rules.lock.json
npx projen bundle-rules
api=$({ diff -rq "$RUNNER_TEMP/before-api" data/api || true; } | wc -l) # 制約が変わったサービスの数（diff は違いがあると 1 で終わる）
if cmp -s src/rules.generated.ts "$RUNNER_TEMP/before.ts" && [ "$api" = 0 ]; then
  echo "nothing that this package ships has changed"
  git checkout -q rules.lock.json
  exit 0
fi
npx projen bundle-docs

node - "$RUNNER_TEMP/before.json" .rules/dist/rules.json "$out" "${repository%.git}/compare/$before...$after" "$api" <<'JS'
const fs = require('fs');
const [, , before, after, out, compare, api] = process.argv;
const read = (f) => {
  const b = JSON.parse(fs.readFileSync(f, 'utf8'));
  return [new Map(b.rules.filter((r) => r.service !== 'terraform' && (r.cfn !== false || r.resourceTypes.some((t) => b.extra?.[t]?.cfn === false))).map((r) => [r.id, JSON.stringify(r)])), JSON.stringify(b.libs)];
};
const [[a, libsA], [b, libsB]] = [read(before), read(after)];
const added = [...b.keys()].filter((id) => !a.has(id));
const removed = [...a.keys()].filter((id) => !b.has(id));
const changed = [...b.keys()].filter((id) => a.has(id) && a.get(id) !== b.get(id));
const list = (name, l) => (l.length ? [`**${name} (${l.length})**`, '', ...l.map((id) => `- \`${id}\``), ''] : []);
const n = (l, word) => (l.length ? [`${l.length} ${word}`] : []);
const what = [...n(added, 'added'), ...n(changed, 'changed'), ...n(removed, 'removed')].join(', ')
  || (libsA === libsB ? 'limits of the AWS API changed' : 'shared helpers changed');
// ルールが増えたら minor、直しと削除だけなら patch で出る
fs.writeFileSync(out, [
  `${added.length ? 'feat' : 'fix'}: update the rules (${what})`,
  '',
  `[What changed in aws-preflight-rules](${compare})`,
  '',
  ...list('Added', added),
  ...list('Changed', changed),
  ...list('Removed', removed),
  ...(libsA === libsB ? [] : ['The helpers that rules share have changed too.', '']),
  ...(api === '0' ? [] : [`The limits of the AWS API have changed for ${api} services.`, '']),
].join('\n'));
JS
