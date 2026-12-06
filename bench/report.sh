#!/bin/bash
# 月次検証の集計: bench/out/*.jsonl と sweep.log をまとめ、
# BROKEN / INCONCLUSIVE / LEFTOVER / REDUNDANT が 1 件でもあれば集約 issue を 1 本起票する。
# 陳腐化（制約が消えた）は実機の BROKEN、不要化（エンジンが追いついた）は
# redundancy.jsonl（bench/out/、redundancy-scan タスクの出力）で拾う。
# GH_TOKEN が必要（GitHub Actions では github.token）。
set -u
cd "$(dirname "$0")/.."
month=$(date -u +%Y-%m)

python3 - <<'EOF' > bench/out/summary.md || exit 1
import glob, json, os, sys

rows = []
for f in sorted(glob.glob('bench/out/*.jsonl')):
    if f.endswith('redundancy.jsonl'):
        continue
    for line in open(f):
        line = line.strip()
        if line:
            rows.append(json.loads(line))
# verify が 1 本でも走れば行は出る（SKIPPED も 1 行）。0 行で「all green」と言うと、結果の置き場所が
# ずれても誰も気づかない（2026-09-04 の #51 から 09-27 まで、artifact が bench/out/out/ に落ちていた）
if not rows:
    sys.exit('report.sh: no verify results under bench/out/*.jsonl')

# 計画した service のルールで行が無いもの = そのシャードが落ちたか、途中で打ち切られたか、
# 結果を上げられなかった。黙って抜けると、残りのシャードだけで「all green」になる
plan = os.environ.get('CDKPF_PLAN', '').strip()
if plan:
    seen = {r['rule'] for r in rows}
    # ルールで絞った dispatch では、絞ったルールだけが「行が無ければおかしい」対象
    only = set(os.environ.get('CDKPF_RULES', '').replace(',', ' ').split())
    for svc in sorted({spec.split('.')[0] for spec in json.loads(plan)}):
        for d in sorted(glob.glob(f'rules/{svc}/*/')):
            rule = os.path.basename(d.rstrip('/'))
            if rule not in seen and (not only or rule in only):
                rows.append({'rule': rule, 'service': svc, 'status': 'INCONCLUSIVE', 'region': '-',
                             'detail': 'no result: the verify job for this rule did not finish or did not upload'})

broken = [r for r in rows if r['status'] == 'BROKEN']
inconc = [r for r in rows if r['status'] == 'INCONCLUSIVE']
skipped = [r for r in rows if r['status'] == 'SKIPPED']
ok = [r for r in rows if r['status'] == 'OK']
try:
    leftover = [l.strip() for l in open('bench/out/sweep.log') if l.startswith('LEFTOVER:')]
except FileNotFoundError:
    leftover = []
# verify-rule.sh が retain 削除で残したリソースは、ルールのログにしか出ない。OK の行に埋もれさせない
leftover += [f"{r['rule']}: {r['detail']}" for r in rows if 'LEFTOVER:' in r.get('detail', '')]
try:
    redundant = [json.loads(l) for l in open('bench/out/redundancy.jsonl') if l.strip()]
except FileNotFoundError:
    redundant = []

print(f"{len(ok)} OK / {len(broken)} BROKEN / {len(inconc)} INCONCLUSIVE / {len(skipped)} skipped / {len(redundant)} REDUNDANT\n")
print("Tick a rule's box when the PR that handles it merges, and close this issue when every box is ticked.\n")

def section(title, items, fmt):
    if not items:
        return
    print(f"## {title}\n")
    for it in items:
        print(fmt(it))
    print()

section('BROKEN — fail template deployed clean (constraint may have drifted)', broken,
        lambda r: f"- [ ] **{r['rule']}** ({r['service']}, {r['region']}): {r['detail']}")
if broken:
    print("Each BROKEN rule is a false positive until it is handled: within seven days, land a PR that either moves the rule to "
          "the new boundary (or deletes it) or demotes it to WARN until it is re-measured (AGENTS.md \"Rule lifecycle\", "
          "\"Staleness has a seven-day deadline\").\n")
# 倒れたが repro.expect の文言ではなかった INCONCLUSIVE は、制約そのものが動いた疑いがある（#470 の 4 本は
# ここに紛れていた）。期待した文と実際の拒否文を並べ、数字か語が少しだけ違うもの（境界や列挙値が動いた形）を上に出す
import difflib, re
MISMATCH = re.compile(r'fail: reason=(.*?)\s*!! INCONCLUSIVE: the fail stack fell for a different reason than repro\.expect \("(.*)"\)')
def mismatch(r):
    m = MISMATCH.search(r.get('detail', ''))
    return (m.group(1), m.group(2)) if m else None
def closeness(got, want):
    # 拒否文のうち期待した文に一番近い同じ長さの窓。言い回しが少し変わっただけなら 1 に近い
    n = len(want)
    return max((difflib.SequenceMatcher(None, got[i:i + n], want).ratio() for i in range(0, max(1, len(got) - n + 1), max(1, n // 4))), default=0)
moved = sorted((r for r in inconc if mismatch(r)), key=lambda r: -closeness(*mismatch(r)))
section('INCONCLUSIVE — rejected, but not with the words repro.expect names (closest first: the constraint may have moved)', moved,
        lambda r: f"- [ ] **{r['rule']}** ({r['service']}, {r['region']})\n  - expected: `{mismatch(r)[1]}`\n  - got: `{mismatch(r)[0][:400]}`")
section('INCONCLUSIVE — could not judge (after retry)', [r for r in inconc if not mismatch(r)],
        lambda r: f"- [ ] **{r['rule']}** ({r['service']}, {r['region']}): {r['detail']}")
section('LEFTOVER — resources not fully reclaimed', leftover, lambda l: f"- {l}")
unrecorded = [r for r in redundant if r.get('kind', 'unrecorded') == 'unrecorded']
partial = [r for r in redundant if r.get('kind') == 'partial']
deletable = [r for r in redundant if r.get('kind') == 'deletable']
section('REDUNDANT — the bundled engine now blocks this by itself; record the version it retires at', unrecorded,
        lambda r: f"- **{r['rule']}** ({r['service']}, upstream={r['upstream']}) is now caught by "
                  f"{', '.join(r['engineRules'])}: {r['detail']}")
if unrecorded:
    print("Record them in one PR: `npx projen redundancy-scan --bisect --write` (AGENTS.md \"Rule lifecycle\").\n")
section('REDUNDANT (partial) — the bundled engine now blocks part of the fail template; move those cases out, keep the rule', partial,
        lambda r: f"- **{r['rule']}** ({r['service']}) <- {', '.join(r['engineRules'])}: {r['detail']}")
section('REDUNDANT — no supported aws-cdk-lib evaluates this any more; delete the rule', deletable,
        lambda r: f"- **{r['rule']}** ({r['service']}): the peerDependency floor reached aws-cdk-lib {r['cdk']}\n"
                  f"  `rm -rf rules/{r['service']}/{r['rule']}/ && npx projen bundle-rules`")

with open('bench/out/counts', 'w') as f:
    f.write(f"{len(broken)} {len(inconc)} {len(leftover)} {len(redundant)}")
EOF

read -r nb ni nl nr < bench/out/counts
cat bench/out/summary.md

if [ "$nb" -gt 0 ] || [ "$ni" -gt 0 ] || [ "$nl" -gt 0 ] || [ "$nr" -gt 0 ]; then
  # issue の本文は 65,536 文字まで。初の全件実行（2026-09-29、INCONCLUSIVE 431 本）はこれを超えて
  # createIssue が落ち、issue が立たなかった。全文はこのジョブのログ（上の cat）にあるので、本文は切って指す
  python3 - "${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-}/actions/runs/${GITHUB_RUN_ID:-}" <<'EOF' > bench/out/issue.md
import sys
body = open('bench/out/summary.md').read()
LIMIT = 60000
if len(body) > LIMIT:
    cut = body.rfind('\n', 0, LIMIT)
    body = body[:cut] + f"\n\n… truncated ({len(body) - cut} more characters). The full list is in the report job log: {sys.argv[1]}\n"
sys.stdout.write(body)
EOF
  gh issue create \
    --title "monthly-verify $month: $nb broken / $nr redundant / $ni inconclusive / $nl leftover" \
    --body-file bench/out/issue.md
else
  echo "all green — no issue filed"
fi
