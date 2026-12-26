#!/bin/bash
# leftovers.py / guard.sh / leftover-issue.sh の自己チェック。アカウントの中身を 1 つの JSON に持つ偽の aws に
# 差し替え、わざと残したものが消えるか、消せないものが知らされるか、他人のものに触らないかを見る。
# 使い方: bash bench/leftovers.test.sh
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/aws" <<'STUB'
#!/usr/bin/env -S python3 -S -E
# 状態は $FAKE。res: [型, リージョン, id, properties]、stacks: [名前, ARN, 状態, 作成時刻]、owner: {id: スタック名}、
# trail: {id: [イベント名, 作成者の ARN]}、deny: 必ず失敗させるサブコマンド、stuck: 消せない id
import fcntl, json, os, sys
a = sys.argv[1:]
opt = lambda k, d=None: a[a.index(k) + 1] if k in a else d
path = os.environ['FAKE']
lock = open(path + '.lock', 'w'); fcntl.flock(lock, fcntl.LOCK_EX)
s = json.load(open(path))
def save():
    json.dump(s, open(path, 'w'))
def fail(code, msg=''):
    sys.stderr.write(f'An error occurred ({code}) when calling the X operation: {msg}\n'); sys.exit(254)
def out(v):
    print(json.dumps(v)); sys.exit(0)
cmd = ' '.join(a[:2]); region = opt('--region')
with open(path + '.calls', 'a') as f: f.write(' '.join(a) + '\n')
if cmd in s.get('deny', []): fail('AccessDeniedException', 'no')
if cmd == 'cloudcontrol list-resources':
    t = opt('--type-name')
    if t in s.get('blind', []): fail('InvalidRequestException', 'Missing Or Invalid ResourceModel property')
    if t in s.get('broken', []): fail('GeneralServiceException', 'not subscribed')
    if t.startswith('AWS::WAFv2::') and '--resource-model' not in a: fail('InvalidRequestException', 'Scope')
    out([[r[2], json.dumps(r[3] if t not in s.get('terse', []) else {})] for r in s['res'] if r[0] == t and r[1] == region])
if cmd == 'cloudcontrol get-resource':
    for r in s['res']:
        if r[:3] == [opt('--type-name'), region, opt('--identifier')]: out(json.dumps(r[3]))
    fail('ResourceNotFoundException', 'gone')
if cmd == 'cloudcontrol delete-resource':
    i = opt('--identifier')
    if i in s.get('stuck', []): out({'OperationStatus': 'FAILED', 'ErrorCode': 'ResourceConflict', 'StatusMessage': 'in use'})
    s['res'] = [r for r in s['res'] if r[2] != i]; save()
    out({'OperationStatus': 'SUCCESS', 'RequestToken': 't'})
if cmd == 'cloudformation list-stacks': out([x for x in s['stacks'] if x[1].split(':')[3] == region])
if cmd == 'cloudformation describe-stack-resources':
    o = s.get('owner', {}).get(opt('--physical-resource-id'))
    out([o]) if o else fail('ValidationError', 'Stack for x does not exist')
if cmd == 'cloudformation describe-stacks':
    for x in s['stacks']:
        if x[1] == opt('--stack-name'): out(x[2])
    fail('ValidationError', 'Stack does not exist')
if cmd == 'cloudformation delete-stack':
    for x in s['stacks']:
        if x[1] == opt('--stack-name') and x[0] not in s.get('stuck', []): x[2] = 'DELETE_COMPLETE'
    save(); sys.exit(0)
if cmd == 'cloudtrail lookup-events':
    e = s.get('trail', {}).get(opt('--lookup-attributes').split('AttributeValue=')[1])
    out([json.dumps({'eventName': e[0], 'userIdentity': {'arn': e[1]}})] if e else [])
if cmd == 'kms describe-key': out('Enabled')
if cmd == 'ec2 describe-volumes': out('in-use' if opt('--volume-ids') in s.get('attached', []) else 'available')
if a[0] in ('rds', 'ec2', 'elasticache', 'redshift', 'opensearch', 'fsx'):
    kind = {'describe-db-snapshots': 'RDS snapshot'}.get(a[1])
    if a[1] == 'delete-db-snapshot':
        s['res'] = [r for r in s['res'] if r[2] != opt('--db-snapshot-identifier')]; save(); sys.exit(0)
    out([[r[2], r[2]] for r in s['res'] if r[0] == kind and r[1] == region])
sys.exit(0)
STUB
chmod +x "$tmp/aws"
export PATH="$tmp:$PATH" FAKE="$tmp/account.json" CDKPF_SETTLE=0 CDKPF_LIST_JOBS=8
unset GITHUB_ACTIONS CDKPF_GUARD
R=us-east-1
U=ffee1eb0-1111-4222-8333-444455556666
RULE=rules/appsync/pf-appsync-api-env-var-count-max/templates/fail.template.json
arn() { echo "arn:aws:cloudformation:$R:1:stack/$1/$2"; }
# このアカウントに前からあるもの: 別の用途のもの、常設のもの、今あるスタックの持ち物
seed() {
  python3 - "$FAKE" "$(arn cdkpf-pf-redshiftserverless-x-fail $U)" "$(arn myapp aaaaaaaa-1111-4222-8333-444455556666)" "$(arn cdkpf-pf-live-rule-with-a-long-name-here-fail bbbbbbbb-1111-4222-8333-444455556666)" "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" <<'PY'
import json, sys
f, old, app, live, now = sys.argv[1:]
R = 'us-east-1'
json.dump({'res': [
    ['AWS::S3::Bucket', R, 'kazu-private-photos', {'BucketName': 'kazu-private-photos'}],
    ['AWS::S3::Bucket', R, 'cdkpf-fixtures-502761806921', {'BucketName': 'cdkpf-fixtures-502761806921'}],
    ['AWS::S3::Bucket', R, 'cdkpf-bench-layers', {'BucketName': 'cdkpf-bench-layers'}],
    ['AWS::IAM::ManagedPolicy', R, 'arn:aws:iam::aws:policy/Someone', {}],
    ['AWS::S3::BucketPolicy', R, 'cdkpf-fixtures-502761806921', {'Bucket': 'cdkpf-fixtures-502761806921'}],
    ['AWS::IAM::Role', R, 'cdkpf-monthly-verify', {'RoleName': 'cdkpf-monthly-verify'}],
    ['AWS::IAM::Role', R, 'cdkpf-glue-probe', {'RoleName': 'cdkpf-glue-probe'}],
    ['AWS::Logs::LogGroup', R, '/aws/lambda/cdkpf-pf-live-rule-with-a-long-name-Fn-abc', {}],
], 'stacks': [
    ['cdkpf-pf-redshiftserverless-x-fail', old, 'DELETE_COMPLETE', '2026-12-22T00:00:00+00:00'],
    ['myapp', app, 'CREATE_COMPLETE', '2026-01-01T00:00:00+00:00'],
    ['preflight-fixtures', app.replace('myapp', 'preflight-fixtures').replace('aaaa', 'cccc'), 'CREATE_COMPLETE', '2026-01-01T00:00:00+00:00'],
    ['cdkpf-pf-live-rule-with-a-long-name-here-fail', live, 'CREATE_IN_PROGRESS', now],
], 'owner': {'cdkpf-glue-probe': 'preflight-fixtures'},
   'blind': ['AWS::AppSync::Resolver'], 'broken': ['AWS::Kinesis::Stream']}, open(f, 'w'))
PY
  : > "$FAKE.calls"
}
put() { # put <python の式で状態を変える>
  python3 -c 'import json, sys; f = sys.argv[1]; s = json.load(open(f)); R = "us-east-1"; exec(sys.argv[2]); json.dump(s, open(f, "w"))' "$FAKE" "$1"
}
has() { python3 -c 'import json, sys; sys.exit(0 if any(r[2] == sys.argv[2] for r in json.load(open(sys.argv[1]))["res"]) else 1)' "$FAKE" "$1"; }
lo() { python3 bench/leftovers.py "$@" --regions $R > "$tmp/out" 2>&1; echo $?; }
fail() { echo "FAIL: $1"; echo "--- out ---"; cat "$tmp/out"; exit 1; }
want() { [ "$1" = "$2" ] || fail "$3 — expected exit $1, got $2"; }
untouched() { # 前からあったものが 1 つも減っていない
  local i
  for i in kazu-private-photos cdkpf-fixtures-502761806921 cdkpf-bench-layers cdkpf-monthly-verify cdkpf-glue-probe \
    /aws/lambda/cdkpf-pf-live-rule-with-a-long-name-Fn-abc; do has "$i" || fail "$1: deleted $i, which the run did not leave behind"; done
}

# --- 月次: 控え → 検証 → 照合 ---
seed
want 0 "$(lo snapshot --out "$tmp/base.json")" "snapshot"
grep -q 'photos\|cdkpf' "$tmp/base.json" && fail "the snapshot becomes a public artifact and must not carry names"
want 0 "$(lo check --baseline "$tmp/base.json" --delete)" "nothing left behind must be clean"
grep -q LEFTOVER "$tmp/out" && fail "a clean account reported a leftover"
grep -q "^check: 7 resources" "$tmp/out" || fail "AWS's own managed policies must not be counted or read one by one"
grep -q 'not covered.*AWS::Kinesis::Stream' "$tmp/out" || fail "a kind whose list always fails must be named as not covered"
untouched "clean check"

# rules/ の全部の型を引くのは上の 1 往復で見た。ここから先は偽のアカウントに出てくる型に絞って速く回す
[ "$(grep -o 'list-resources --type-name [^ ]*' "$FAKE.calls" | sort -u | wc -l)" -gt 300 ] || fail "the check must list every kind the fixtures use"
export CDKPF_TYPES="AWS::S3::Bucket AWS::IAM::Role AWS::Logs::LogGroup AWS::AppSync::GraphQLApi AWS::RedshiftServerless::Namespace AWS::EC2::Volume AWS::EC2::NetworkInterface AWS::DynamoDB::Table AWS::KMS::Key AWS::Kinesis::Stream AWS::AppSync::Resolver AWS::WAFv2::WebACL AWS::SQS::Queue"
want 0 "$(lo snapshot --out "$tmp/base.json")" "snapshot"

# 12/25 に見つかった残り方を、わざと残す
put 's["res"] += [
  ["AWS::AppSync::GraphQLApi", R, "arn:aws:appsync:us-east-1:1:apis/abc", {"Name": "api1", "ApiId": "abc"}],
  ["AWS::RedshiftServerless::Namespace", R, "pfrss-'$U'", {"NamespaceName": "pfrss-'$U'"}],
  ["AWS::Logs::LogGroup", R, "/aws/lambda/cdkpf-pf-x-fail-Fn-1", {}],
  ["AWS::EC2::Volume", R, "vol-052dd0bdd0b09c107", {"Size": 80}],
  ["AWS::IAM::Role", R, "cdkpf-emu-lam-20234", {"RoleName": "cdkpf-emu-lam-20234"}],
  ["RDS snapshot", R, "cdkpf-pf-rds-x-pass-snapshot-db-1", {}],
  ["AWS::S3::Bucket", R, "someone-elses-new-bucket", {"BucketName": "someone-elses-new-bucket"}],
  ["AWS::IAM::Role", R, "cdkpf-probe-role", {"RoleName": "cdkpf-probe-role"}],
  ["AWS::EC2::NetworkInterface", R, "eni-0123456789abcdef0", {}],
  ["AWS::EC2::Volume", R, "vol-0bbbbbbbbbbbbbbbb", {}],
  ["AWS::DynamoDB::Table", R, "myapp-new-table", {"TableName": "myapp-new-table"}]]
s["owner"]["myapp-new-table"] = "myapp"; s["attached"] = ["vol-0bbbbbbbbbbbbbbbb"]
s["trail"] = {"abc": ["CreateGraphqlApi", "arn:aws:sts::1:assumed-role/cdkpf-monthly-verify/GitHubActions"],
              "cdkpf-probe-role": ["CreateRole", "arn:aws:sts::1:assumed-role/cdkpf-monthly-verify/GitHubActions"],
              "someone-elses-new-bucket": ["CreateBucket", "arn:aws:sts::1:assumed-role/admin/kazu"]}'
cp "$FAKE" "$tmp/leaked.json"
want 3 "$(GITHUB_ACTIONS=1 lo check --baseline "$tmp/base.json" --delete)" "leftovers must not read as clean"
untouched "monthly check"
for i in arn:aws:appsync:us-east-1:1:apis/abc "pfrss-$U" /aws/lambda/cdkpf-pf-x-fail-Fn-1 cdkpf-pf-rds-x-pass-snapshot-db-1 cdkpf-probe-role; do
  has "$i" && fail "$i was made by the verification and is still there"
  grep -qF "sweep: reclaimed" "$tmp/out" && grep -qF "$i" "$tmp/out" || fail "the reclaimed $i was not named"
done
# 証拠の無いものは消さずに知らせる
for i in vol-052dd0bdd0b09c107 cdkpf-emu-lam-20234; do
  has "$i" || fail "$i was deleted without evidence"
  grep -q "^LEFTOVER: .*$i" "$tmp/out" || fail "$i survived and nobody was told"
done
has someone-elses-new-bucket || fail "deleted a bucket someone else made during the run"
grep -q '^LEFTOVER: AWS::S3::Bucket <name withheld' "$tmp/out" || fail "an unexplained new bucket must be reported"
grep -q 'someone-elses' "$tmp/out" && fail "the name of a resource that is not ours went into a public log"
grep -q 'myapp-new-table\|eni-0123\|vol-0bbb' "$tmp/out" && fail "a live stack's resource, a service's ENI or an attached volume was reported"
[ "$(grep -c '^LEFTOVER' "$tmp/out")" = 3 ] || fail "expected exactly 3 leftover lines"

# --delete が無ければ見るだけ
cp "$tmp/leaked.json" "$FAKE"; : > "$FAKE.calls"
want 3 "$(lo check --baseline "$tmp/base.json")" "check without --delete"
grep -q ' delete-' "$FAKE.calls" && fail "check without --delete deleted something"
grep -q 'someone-elses-new-bucket' "$tmp/out" || fail "outside CI the name must be shown"

# 消せなかったものは理由つきで残る
cp "$tmp/leaked.json" "$FAKE"; put 's["stuck"] = ["/aws/lambda/cdkpf-pf-x-fail-Fn-1"]'
want 3 "$(lo check --baseline "$tmp/base.json" --delete)" "a failed delete"
grep -q '^LEFTOVER: .*/aws/lambda/cdkpf-pf-x-fail-Fn-1 .*could not be deleted: ResourceConflict: in use' "$tmp/out" || fail "a failed delete was not reported with its reason"

# 控えが届かなかったら、黙って浅い確認にしない
cp "$tmp/leaked.json" "$FAKE"
want 3 "$(lo check --baseline "$tmp/nowhere.json" --delete)" "a missing snapshot"
grep -q '^LEFTOVER: no snapshot' "$tmp/out" || fail "a missing snapshot was not reported"

# 控えのときは引けた種類が引けなくなったら、残り無しとは言わない
seed; put 's["broken"].append("AWS::EC2::Volume")'
want 3 "$(lo check --baseline "$tmp/base.json" --delete)" "a kind that became unreadable"
grep -q '^LEFTOVER: could not list 1 kinds.*AWS::EC2::Volume' "$tmp/out" || fail "the unreadable kind was not named"

# 権限が無いと全部が空に見える
seed; put 's["deny"] = ["cloudcontrol list-resources"]'
want 4 "$(lo check --delete)" "a denied account must not read as an empty one"
grep -q '^LEFTOVER: could not check for leftovers' "$tmp/out" || fail "the denial was not reported"

# スタックの一覧が引けないと持ち主を確かめられない。消さずに知らせる
cp "$tmp/leaked.json" "$FAKE"; put 's["deny"] = ["cloudformation list-stacks"]'; : > "$FAKE.calls"
want 4 "$(lo check --baseline "$tmp/base.json" --delete)" "unreadable stacks"
grep -q '^LEFTOVER: could not check for leftovers: list-stacks' "$tmp/out" || fail "the unreadable stack list was not reported"
grep -q ' delete-' "$FAKE.calls" && fail "deleted without knowing who owns what"

# --- 毎日: 控えなし。名前で分かるものだけ。一覧が名前を返さない型は中身を読む ---
cp "$tmp/leaked.json" "$FAKE"
put 's["terse"] = ["AWS::KMS::Key"]; s["res"].append(["AWS::KMS::Key", R, "11111111-2222-4333-8444-555555555555", {"Tags": [{"Key": "aws:cloudformation:stack-name", "Value": "cdkpf-empty-i1"}]}])
s["stacks"].append(["cdkpf-pf-old-fail", "arn:aws:cloudformation:us-east-1:1:stack/cdkpf-pf-old-fail/dddddddd-1111-4222-8333-444455556666", "CREATE_IN_PROGRESS", "2026-01-01T00:00:00+00:00"])'
want 3 "$(lo check --delete)" "the daily check"
untouched "daily check"
has "pfrss-$U" && fail "the stack UUID in the name is evidence even without a snapshot"
grep -q '^LEFTOVER: .*cdkpf-emu-lam-20234' "$tmp/out" || fail "a hand-made cdkpf role must be reported by the daily check"
grep -q '^LEFTOVER: AWS::KMS::Key 11111111' "$tmp/out" || fail "a kind whose list returns no names was not read"
grep -q '^LEFTOVER: stack cdkpf-pf-old-fail .*still there' "$tmp/out" || fail "a stack in progress for hours must be reported"
grep -q 'stack cdkpf-pf-live-rule' "$tmp/out" && fail "a stack that just started belongs to a run in progress"
has someone-elses-new-bucket || fail "the daily check deleted something that is not ours"

# cdkpf の付かないフィクスチャの名前で、前から残っているもの（2026-12-06 の月次で「既に存在する」と出た
# pfrss-snapcopy-f）。控えにも載っているので前後の比較では見えない。毎日と月次の両方で知らせ、消しはしない
seed
put 's["res"] += [["AWS::RedshiftServerless::Namespace", R, "pfrss-snapcopy-f", {"NamespaceName": "pfrss-snapcopy-f"}],
  ["AWS::AppSync::GraphQLApi", R, "arn:aws:appsync:us-east-1:1:apis/old", {"Name": "api1"}],
  ["AWS::RedshiftServerless::Namespace", R, "myapp-dw", {"NamespaceName": "myapp-dw"}],
  ["AWS::SQS::Queue", R, "https://sqs/1/owned", {"QueueName": "my-queue"}]]
s["owner"]["https://sqs/1/owned"] = "myapp"'
want 0 "$(lo snapshot --out "$tmp/old.json")" "snapshot with old leftovers"
for how in "" "--baseline $tmp/old.json"; do
  want 3 "$(lo check --delete $how)" "an old leftover under a fixture name ($how)"
  grep -q '^LEFTOVER: .*pfrss-snapcopy-f .*named like a fixture' "$tmp/out" || fail "an old leftover without cdkpf in its name must be reported"
  grep -q '^LEFTOVER: .*apis/old ' "$tmp/out" || fail "an old API under a fixture's fixed name must be reported"
  has pfrss-snapcopy-f && has arn:aws:appsync:us-east-1:1:apis/old || fail "a name alone is not enough to delete"
  [ "$(grep -c '^LEFTOVER' "$tmp/out")" = 2 ] || fail "only the two old leftovers may be reported"
done
want 3 "$(GITHUB_ACTIONS=1 lo check --delete)" "the same leftovers in a public log"
grep -q '^LEFTOVER: .*pfrss-snapcopy-f ' "$tmp/out" || fail "a fixture's own name may be shown"
grep -q 'apis/old' "$tmp/out" && fail "an ARN of something that may not be ours went into a public log"

# --- 手元: guard.sh が包む ---
guard() { bash bench/guard.sh --region $R "$@" > "$tmp/out" 2>&1; echo $?; }
cat > "$tmp/leak.sh" <<'LEAK'
#!/bin/bash
# スタックの外に残す（API が途中で倒れた形）、cdkpf の名前で残す、スタックを作ったまま死ぬ
python3 -c 'import json, os; f = os.environ["FAKE"]; s = json.load(open(f)); R = "us-east-1"; exec(os.environ["LEAK"]); json.dump(s, open(f, "w"))'
[ -z "${LEAK_STACK:-}" ] || echo "$LEAK_STACK" >> "$CDKPF_STACKS_FILE"
exit "${LEAK_EXIT:-0}"
LEAK
seed
want 7 "$(LEAK='pass' LEAK_EXIT=7 guard -- bash "$tmp/leak.sh")" "a clean run keeps the command's own exit code"
S=$(arn cdkpf-tri-1 eeeeeeee-1111-4222-8333-444455556666)
want 0 "$(LEAK='s["res"].append(["AWS::IAM::Role", R, "cdkpf-emu-lam-1", {"RoleName": "cdkpf-emu-lam-1"}])
s["stacks"].append(["cdkpf-tri-1", "'"$S"'", "CREATE_COMPLETE", "2099-01-01T00:00:00+00:00"])' LEAK_STACK=$S guard -- bash "$tmp/leak.sh")" "what the guard can clean up is not a leftover"
has cdkpf-emu-lam-1 && fail "the guard did not delete a cdkpf resource the command made"
grep -q 'deleted the stack cdkpf-tri-1' "$tmp/out" || fail "the guard did not delete a stack the command left running"
untouched "guard"
want 5 "$(LEAK='s["res"].append(["AWS::EC2::Volume", R, "vol-0aaaaaaaaaaaaaaaa", {}])' guard -- bash "$tmp/leak.sh")" "a leftover must not exit 0"
grep -q '^LEFTOVER: .*vol-0aaaaaaaaaaaaaaaa' "$tmp/out" || fail "the guard did not name the leftover"
seed
want 5 "$(LEAK='s["stacks"].append(["cdkpf-x", "'"${S/cdkpf-tri-1/cdkpf-x}"'", "CREATE_COMPLETE", "2099-01-01T00:00:00+00:00"])' guard -- bash "$tmp/leak.sh")" "a stack the command did not write down"
grep -q '^LEFTOVER: stack cdkpf-x' "$tmp/out" || fail "a cdkpf stack made during the run was not reported"
# 1 ルールだけを包んだとき: テンプレートに書いた名前と一致すれば自分のもの
seed
name=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["Resources"]["Target"]["Properties"]["Name"])' $RULE)
want 0 "$(LEAK='s["res"].append(["AWS::AppSync::GraphQLApi", R, "arn:aws:appsync:us-east-1:1:apis/z", {"Name": "'"$name"'"}])' guard --template $RULE -- bash "$tmp/leak.sh")" "an API that CloudFormation lost track of"
has arn:aws:appsync:us-east-1:1:apis/z && fail "the half-created API is still there"
grep -q 'list-resources --type-name AWS::SQS::Queue' "$FAKE.calls" && fail "guarding one rule must not list every kind"
# 一覧が引けない認証では、作り始めない
seed; put 's["deny"] = ["cloudcontrol list-resources"]'
want 4 "$(guard -- touch "$tmp/started")" "no way to check afterwards"
[ -e "$tmp/started" ] && fail "the command ran although nothing could be checked"
# 途中で止めても片付ける
seed
LEAK='s["res"].append(["AWS::IAM::Role", R, "cdkpf-int", {"RoleName": "cdkpf-int"}])' \
  bash bench/guard.sh --region $R -- bash -c 'bash "$1"; kill -TERM $PPID; exit 143' _ "$tmp/leak.sh" > "$tmp/out" 2>&1
want 143 $? "an interrupted run"
has cdkpf-int && fail "an interrupted run was not cleaned up"

# --- issue は 1 本に保つ ---
cat > "$tmp/gh" <<'STUB'
#!/bin/bash
echo "gh $*" >> "$GH_CALLS"
case "$*" in "issue list"*) echo "${GH_OPEN:-}" ;; esac
STUB
chmod +x "$tmp/gh"; export GH_CALLS="$tmp/gh.calls"
issue() { : > "$GH_CALLS"; bash bench/leftover-issue.sh "$tmp/log" > "$tmp/out" 2>&1; echo $?; }
printf 'LEFTOVER: x\ncheck: 1 resources\n' > "$tmp/log"
want 3 "$(issue)" "leftovers turn the daily check red"; grep -q 'issue create' "$GH_CALLS" || fail "no issue was filed"
want 3 "$(GH_OPEN=9 issue)" "still there"; grep -q 'issue edit 9' "$GH_CALLS" || fail "the open issue was not reused"
grep -q 'issue create' "$GH_CALLS" && fail "a second issue was filed for the same leftovers"
printf 'check: 1 resources\n' > "$tmp/log"
want 0 "$(GH_OPEN=9 issue)" "clean"; grep -q 'issue close 9' "$GH_CALLS" || fail "the issue was not closed once clean"
printf 'sweep done\n' > "$tmp/log"
want 3 "$(issue)" "a check that died"; grep -q 'did not finish' "$tmp/out" || fail "a check that died read as clean"

echo "leftovers.test.sh: OK"
