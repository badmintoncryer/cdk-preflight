#!/bin/bash
# AWS に何かを作るコマンドを包み、終わったあとに残ったものを消して、消せなければ知らせる。
# 使い方: bash bench/guard.sh [--template <file>]... [--region <region>] -- <command...>
#   例: bash bench/guard.sh -- python3 measure.py
# 手元の測定やエミュレーターとの突き合わせは必ずこれで包む（AGENTS.md "Nothing stays behind"）。
# verify-rule.sh / verify-omission.sh / verify-quota.sh は、手で動かすと自分でこれに包まれる。
#
# 前後の一覧（bench/leftovers.py）を比べるので、作り方がスタックでも API でも、どの型でも見える。包むのは
# 1 度に 1 本にする: 並べて回すと、相手が作っている途中の cdkpf-* を自分の残りと取り違える。
# 包まれた側は、作ったスタックの ARN を $CDKPF_STACKS_FILE に 1 行ずつ書いておくと、途中で落ちても消える。
# exit: 包んだコマンドの exit / 5=残りがある（LEFTOVER 行。包んだコマンドの結果より優先する）
#       4=始める前の一覧が引けない（作っても片付いたか確かめられないので、何も作らずにやめる）
set -u
here=$(cd "$(dirname "$0")" && pwd)
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --template) args+=(--template "$2"); shift 2 ;;
    --region) args+=(--regions "$2"); shift 2 ;;
    --) shift; break ;;
    *) echo "usage: guard.sh [--template <file>]... [--region <region>] -- <command...>"; exit 1 ;;
  esac
done
[ $# -gt 0 ] || { echo "usage: guard.sh [--template <file>]... [--region <region>] -- <command...>"; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if ! python3 "$here/leftovers.py" snapshot --out "$work/before.json" ${args[@]+"${args[@]}"}; then
  echo "!! guard: could not list what exists now, so nothing was started (credentials or permissions?)"
  exit 4
fi
: > "$work/stacks"
# Ctrl-C は包んだコマンドにも届く。こちらは死なずに片付けまで進む
trap 'echo "guard: interrupted, cleaning up before exit"' INT TERM HUP
CDKPF_GUARD=0 CDKPF_STACKS_FILE="$work/stacks" "$@"
rc=$?
python3 "$here/leftovers.py" check --delete --baseline "$work/before.json" --stacks "$work/stacks" ${args[@]+"${args[@]}"} | tee "$work/check"
if grep -q '^LEFTOVER' "$work/check" || ! grep -q '^check:' "$work/check"; then
  echo "!! guard: something is still in the account (the command itself exited $rc). Remove it by hand, or re-run: python3 bench/leftovers.py check --delete"
  exit 5
fi
exit "$rc"
