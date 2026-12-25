#!/bin/bash
# 毎日の残り物の確認（leftover-check ワークフロー）の結果を issue 1 本に保つ。残りがあれば立てるか書き換え、
# 無くなれば閉じる。毎日新しい issue を立てると埋もれるので、開いているものを使い回す。
# 使い方: bash bench/leftover-issue.sh <sweep.sh と leftovers.py check の出力>
# exit: 0=残り無し / 3=残りあり、または確認が最後まで終わっていない（ワークフローを赤くして通知を出す）
set -u
log="${1:?usage: leftover-issue.sh <log>}"
title='bench: verification resources left in AWS'
lines=$(grep '^LEFTOVER' "$log" | sort -u)
# 途中で落ちた確認は「残り無し」と同じ顔をする。締めの行が無ければそれ自体を知らせる
grep -q '^check:' "$log" || lines="${lines:+$lines
}LEFTOVER: the check itself did not finish, so nothing is known about what is left"
open=$(gh issue list --state open --limit 500 --json number,title --jq ".[] | select(.title == \"$title\") | .number" | head -1) || exit 3
if [ -z "$lines" ]; then
  echo "nothing left"
  [ -z "$open" ] || gh issue close "$open" --comment "The daily check found nothing left."
  exit 0
fi
body=$(mktemp)
trap 'rm -f "$body"' EXIT
{
  echo "The daily check found these in the verification account. What it can tie to a bench stack it deletes by itself; the rest needs a person."
  echo
  sed 's/^LEFTOVER: */- [ ] /' <<<"$lines" | head -c 50000
  echo
  echo "Run \`python3 bench/leftovers.py check\` with credentials for the account to see withheld names. This text is rewritten on every run (last: ${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-}/actions/runs/${GITHUB_RUN_ID:-}), and the issue closes when nothing is left."
} > "$body"
if [ -n "$open" ]; then gh issue edit "$open" --body-file "$body"; else gh issue create --title "$title" --body-file "$body"; fi
printf '%s\n' "$lines"
exit 3
