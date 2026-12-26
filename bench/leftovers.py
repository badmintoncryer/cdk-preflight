#!/usr/bin/env python3
"""検証が AWS に残したものを、種類ごとの分岐を書かずに見つけて消す。

    python3 bench/leftovers.py snapshot --out F [--template T ...] [--regions a,b]
    python3 bench/leftovers.py check [--baseline F] [--template T ...] [--stacks F] [--delete] [--regions a,b]

sweep.sh は「スタック」「cdkpf タグ」「種類ごとに書いた一覧」で探すので、書いていない種類は残っても黙っていた。
2026-12-25 に見つかった残り物はどれも、スタックが DELETE_COMPLETE になったあとに残っていた:
  - EBS ボリューム: AMI のルートが DeleteOnTermination=false。スタックのリソースですらない
  - AppSync の API / Redshift Serverless の名前空間: 作成ハンドラーが「作る → 設定を足す」の 2 手目で倒れ、
    CloudFormation が物理 ID を知らないまま終わる（だからスタックの物理 ID を控えても見つからない）
  - ロググループ: Lambda などが自分で作る
ここでは Cloud Control API の ListResources で、rules/ のテンプレートに出てくる型を全部引く。フィクスチャに
新しい型が増えれば、ここには何も足さなくても見る対象が増える。

見つけるのは広く、消すのは狭く。消すのは、検証が作った証拠があるものだけ:
  strong  名前かタグに cdkpf-pf-（ベンチのスタック名）か cdkpf-* スタックの UUID が入っている。いつ作られたものでも消す
  run     snapshot のあとに現れ、CloudTrail で作成者が月次のロール（CDKPF_PRINCIPAL）。または 1 ルールだけを
          包んだとき（--template）に、そのテンプレートに書いた名前と一致する
  weak    名前かタグに cdkpf が入っているだけ。1 ルールか 1 コマンドを包んだとき（--stacks）に、そのあいだに
          現れたものなら消す。月次と毎日の確認では報告だけ（並行している手元の実験を壊さないため）
  alike   フィクスチャに書いた名前と同じか、同じ書き出しの名前（pfrss-… など）。cdkpf が付かない名前で前から
          残っているものを見逃さないための報告だけの印で、消さない
  none    snapshot のあとに現れたが、証拠が無い。消さずに報告する
今あるスタックの持ち物は、誰のスタックでも触らない。常設のもの（KEEP）も触らない。

exit: 0=残り無し / 3=残りあり（LEFTOVER 行） / 4=一覧がほとんど引けない（認証や権限）
"""
import argparse
import concurrent.futures
import datetime
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGIONS = ['ap-northeast-1', 'us-east-1', 'us-west-2']
JOBS = int(os.environ.get('CDKPF_LIST_JOBS', '12'))
SETTLE = int(os.environ.get('CDKPF_SETTLE', '45'))
STACK_MAX_AGE = 4 * 3600  # sweep.sh が触らない「作業中」のスタックも、これより古ければ報告する
PRINCIPAL = os.environ.get('CDKPF_PRINCIPAL', 'cdkpf-monthly-verify')
PUBLIC = bool(os.environ.get('GITHUB_ACTIONS'))  # ログも issue も公開される

# 常設のもの。bench/fixtures.sh が作るものと、検証そのものが使うロール。スタック preflight-fixtures の中身は
# 「今あるスタックの持ち物」として外れるので、ここに要るのはスタックの外にあるものだけ
KEEP = re.compile(r'^(AWS::IAM::(Role|Policy|ManagedPolicy)\|.*\bcdkpf-monthly-verify\b.*'
                  r'|AWS::S3::Bucket(Policy)?\|cdkpf-(bench-layers.*|fixtures-\d+(-[a-z0-9-]+)?)'
                  r'|AWS::SSM::Parameter\|/cdkpf/fixtures/.*'
                  r'|AWS::CodeCommit::Repository\|cdkpf-probe'
                  r'|AWS::ElasticLoadBalancingV2::TrustStore\|cdkpf-xregion'
                  r'|AWS::CertificateManager::Certificate\|(cdkpf\.appnao\.com|cdkpf-xregion\.invalid)'
                  r'|AWS::ECR::Repository\|cdkpf-bench-image)$')
# AWS が勝手に作っては消すもの。証拠があるときだけ扱う
CHURN = {'AWS::EC2::NetworkInterface', 'AWS::EC2::NetworkInterfaceAttachment', 'AWS::EC2::VolumeAttachment'}
# 一覧に AWS のものが混ざり、1 つずつ読むとすぐ絞られる型。ID がそのまま名前なので読まなくてよい
NO_READ = CHURN | {'AWS::CodePipeline::CustomActionType'}
GLOBAL = re.compile(r'^AWS::(IAM|CloudFront|Route53|Organizations|Budgets|CE|BCMDataExports|BillingConductor)::')
STRONG = re.compile(r'cdkpf-pf-[a-z0-9]')
WEAK = re.compile(r'cdkpf', re.I)
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
# AWS が全アカウントに見せているもの（IAM の管理ポリシーだけで 1,600 本ある）
AWS_OWNED = re.compile(r'^arn:aws[a-z-]*:[^:]*:[^:]*:aws:')
OPAQUE = re.compile(r'^(vol|snap|vpc|subnet|sg|i|igw|nat|eipalloc|rtb|acl|lt|vpce|tgw|vpn|cgw|vgw|fs|pl)-[0-9a-f]{8,17}$')
CREATES = re.compile(r'^(Create|Run|Put|Import|Request|Register|Allocate|Start|Copy|Restore)')

# 一覧に入力が要る型のうち、値が決まっているもの
LIST_MODELS = {
    'AWS::OpenSearchServerless::AccessPolicy': [{'Type': 'data'}],
    'AWS::OpenSearchServerless::LifecyclePolicy': [{'Type': 'retention'}],
    'AWS::OpenSearchServerless::SecurityPolicy': [{'Type': 'encryption'}, {'Type': 'network'}],
    'AWS::OpenSearchServerless::SecurityConfig': [{'Type': 'saml'}, {'Type': 'iamidentitycenter'}, {'Type': 'iamfederation'}],
    **{f'AWS::WAFv2::{t}': [{'Scope': 'REGIONAL'}, {'Scope': 'CLOUDFRONT'}] for t in ('WebACL', 'RuleGroup', 'IPSet', 'RegexPatternSet')},
}
# 副産物として出る型。テンプレートに無くても、1 ルールだけを包んだときにも必ず見る
ALWAYS = ['AWS::Logs::LogGroup', 'AWS::EC2::Volume', 'AWS::S3::Bucket', 'AWS::IAM::Role']
# Cloud Control が一覧に対応していないもの: 表示名 -> (関わる型の接頭辞, 一覧, [id, 名前に使う文字列] を返す式, 削除)
CLI_KINDS = {
    'OpenSearch domain': (('AWS::OpenSearchService::', 'AWS::Elasticsearch::'), ['opensearch', 'list-domain-names'],
                          'DomainNames[].[DomainName,DomainName]', ['opensearch', 'delete-domain', '--domain-name']),
    'FSx file system': (('AWS::FSx::',), ['fsx', 'describe-file-systems'],
                        'FileSystems[].[FileSystemId,to_string(Tags)]', ['fsx', 'delete-file-system', '--file-system-id']),
    # RDS は DeletionPolicy を書かないと、スタックの削除時に手動スナップショットを残す（verify-rule.sh の localize_rds）
    'RDS snapshot': (('AWS::RDS::',), ['rds', 'describe-db-snapshots', '--snapshot-type', 'manual'],
                     'DBSnapshots[].[DBSnapshotIdentifier,DBInstanceIdentifier]', ['rds', 'delete-db-snapshot', '--db-snapshot-identifier']),
    'RDS cluster snapshot': (('AWS::RDS::', 'AWS::DocDB::', 'AWS::Neptune::'),
                             ['rds', 'describe-db-cluster-snapshots', '--snapshot-type', 'manual'],
                             'DBClusterSnapshots[].[DBClusterSnapshotIdentifier,DBClusterIdentifier]',
                             ['rds', 'delete-db-cluster-snapshot', '--db-cluster-snapshot-identifier']),
    'EBS snapshot': (('AWS::EC2::Volume', 'AWS::EC2::Instance'), ['ec2', 'describe-snapshots', '--owner-ids', 'self'],
                     'Snapshots[].[SnapshotId,to_string([Description,Tags])]', ['ec2', 'delete-snapshot', '--snapshot-id']),
    'ElastiCache snapshot': (('AWS::ElastiCache::',), ['elasticache', 'describe-snapshots', '--snapshot-source', 'user'],
                             'Snapshots[].[SnapshotName,SnapshotName]', ['elasticache', 'delete-snapshot', '--snapshot-name']),
    'Redshift snapshot': (('AWS::Redshift::',), ['redshift', 'describe-cluster-snapshots', '--snapshot-type', 'manual'],
                          'Snapshots[].[SnapshotIdentifier,ClusterIdentifier]',
                          ['redshift', 'delete-cluster-snapshot', '--snapshot-identifier']),
}
# IAM のアクション接頭辞が型のサービス名と違うもの
ACTION_SERVICE = {'elasticloadbalancing': 'elasticloadbalancingv2', 'acm': 'certificatemanager', 'es': 'opensearchservice',
                  'kafka': 'msk', 'states': 'stepfunctions', 'cognito-idp': 'cognito'}

ENV = {**os.environ, 'AWS_RETRY_MODE': 'adaptive', 'AWS_MAX_ATTEMPTS': '8', 'AWS_PAGER': ''}
TRANSIENT = re.compile(r'Throttl|Rate exceeded|TooManyRequests|ServiceInternalError|InternalFailure|timed out|Could not connect')


TRAIL = threading.Lock()


def aws(*args, tries=3):
    """-> (0, JSON か None) / (rc, エラー文)"""
    for n in range(tries):
        p = subprocess.run(['aws', *args, '--output', 'json'], capture_output=True, text=True, env=ENV)
        if p.returncode == 0:
            return 0, json.loads(p.stdout) if p.stdout.strip() else None
        err = ' '.join(p.stderr.split())
        if n + 1 < tries and TRANSIENT.search(err):
            time.sleep(2 ** (n + 1))
            continue
        return p.returncode, err
    raise AssertionError('unreachable')


def reason(err):
    m = re.search(r'\((\w+)\)', err)
    return m.group(1) if m else (err[:80] or 'no message')


def all_types():
    if os.environ.get('CDKPF_TYPES'):  # 自己テスト用に絞る
        return set(os.environ['CDKPF_TYPES'].split())
    out = set(ALWAYS)
    for f in glob.glob(os.path.join(ROOT, 'rules/*/*/templates/*.json')):
        out |= types_in(f)
    return out


def types_in(path):
    try:
        with open(path) as fh:
            res = json.load(fh).get('Resources') or {}
    except (OSError, ValueError):
        return set()
    return {r['Type'] for r in res.values() if isinstance(r, dict) and str(r.get('Type', '')).startswith('AWS::')}


# どのアカウントにも最初からある名前。フィクスチャも使うが、残り物ではない
RESERVED = {'default', 'primary', 'awsdatacatalog', 'aws-runshellscript', 'dms-vpc-role'}


def own_name(kind, key):
    """そのリソース自身の名前のプロパティか（ServiceName や EngineName のように、ほかのものを指す名前は外す）"""
    return key == 'Name' or (key.endswith('Name') and key[:-4].lower() in kind.rsplit('::', 1)[-1].lower())


def fixture_names():
    """{型: (固定の名前, 名前の書き出し)}。書き出しは Fn::Join / Fn::Sub の先頭の文字列で、スタックごとに後ろが変わるもの"""
    out = {}
    for f in glob.glob(os.path.join(ROOT, 'rules/*/*/templates/*.json')):
        with open(f) as fh:
            res = json.load(fh).get('Resources') or {}
        for r in res.values():
            fixed, starts = out.setdefault(r.get('Type'), (set(), set()))
            for k, v in (r.get('Properties') or {}).items():
                if not own_name(r['Type'], k):
                    continue
                start = None
                if isinstance(v, dict) and isinstance(v.get('Fn::Sub'), (str, list)):
                    s = v['Fn::Sub'] if isinstance(v['Fn::Sub'], str) else v['Fn::Sub'][0]
                    v, start = (s, None) if '${' not in s else (None, s.split('${')[0])
                elif isinstance(v, dict) and isinstance(v.get('Fn::Join'), list):
                    sep, parts = v['Fn::Join']
                    start = parts[0] + sep if isinstance(parts, list) and parts and isinstance(parts[0], str) else None
                if isinstance(v, str) and len(v) >= 4 and v.lower() not in RESERVED:
                    fixed.add(v)
                # /aws/… や arn:… は AWS の決まった書き出しで、検証の印にならない
                if start and len(start) >= 5 and not re.match(r'/aws/|arn:|aws-|CodeDeployDefault', start):
                    starts.add(start)
    return out


def alike(kind, ident, p, fixtures):
    fixed, starts = fixtures.get(kind, ((), ()))
    own = [ident, re.split(r'[/:|]', ident)[-1]] + [v for k, v in p.items() if own_name(kind, k) and isinstance(v, str)]
    return any(t in fixed or t.startswith(tuple(starts)) for t in own)


def template_types(paths):
    """1 ルールだけを包むとき: テンプレートの型と副産物の型。probe（Lambda）が API で直接作るものは、
    ロールに書いた <service>:Create* から、そのサービスの型を丸ごと足す"""
    out, services = set(ALWAYS), set()
    for p in paths:
        out |= types_in(p)
        with open(p) as fh:
            services |= {ACTION_SERVICE.get(s, s) for s in re.findall(r'"([a-z0-9-]+):(?:Create|Allocate|Run|\*)', fh.read())}
    services -= {'logs', 'ec2'}  # ロググループと ENI のための定型の許可。型は ALWAYS かテンプレートに出る
    if services:
        out |= {t for t in all_types() if t.split('::')[1].lower() in services}
    return out


def tasks_for(types, regions, full):
    home = 'us-east-1'
    for t in sorted(types):
        if t in ('AWS::CloudFormation::Stack', 'AWS::CloudFormation::CustomResource'):
            continue  # スタックは stacks() で見る
        for r in regions:
            if GLOBAL.match(t) and r != home and home in regions:
                continue
            for m in LIST_MODELS.get(t, [None]):
                if m and m.get('Scope') == 'CLOUDFRONT' and r != home:
                    continue
                yield t, r, m
    for kind, (prefixes, *_rest) in CLI_KINDS.items():
        if full or any(t.startswith(p) for t in types for p in prefixes):
            for r in regions:
                yield kind, r, None


def list_one(kind, region, model):
    """-> ('ok', [(id, properties)]) / ('blind', 理由) / ('error', 理由)"""
    if kind in CLI_KINDS:
        _p, cmd, query, _d = CLI_KINDS[kind]
        rc, out = aws(*cmd, '--region', region, '--query', query)
        return ('ok', [(i, {'Name': str(n)}) for i, n in out or []]) if rc == 0 else ('error', reason(out))
    args = ['cloudcontrol', 'list-resources', '--type-name', kind, '--region', region]
    if model:
        args += ['--resource-model', json.dumps(model)]
    rc, out = aws(*args, '--query', 'ResourceDescriptions[].[Identifier,Properties]')
    if rc == 0:
        return 'ok', [(i, props(p)) for i, p in out or []]
    # 親の ID が要る型（API Gateway のメソッドなど）と、そのリージョンに無い型。親のほうで見る
    if re.search(r'UnsupportedAction|TypeNotFound|InvalidRequest|ValidationException', out):
        return 'blind', reason(out)
    return 'error', reason(out)


def props(raw):
    try:
        v = json.loads(raw or '{}')
    except ValueError:
        return {}
    return v if isinstance(v, dict) else {}


def list_all(tasks):
    found, blind, errors = {}, {}, {}
    with concurrent.futures.ThreadPoolExecutor(JOBS) as ex:
        for (kind, region, _m), (st, val) in zip(tasks, ex.map(lambda t: list_one(*t), tasks)):
            if st == 'ok':
                for i, p in val:
                    if not AWS_OWNED.match(i):
                        found[(kind, region, i)] = p
            else:
                (blind if st == 'blind' else errors)[f'{kind}|{region}'] = val
    return found, blind, errors


def digest(key):
    # 控えは公開リポジトリの artifact になるので、ID は平文で置かない（同じアカウントに他の用途のものがある）
    return hashlib.sha256('|'.join(key).encode()).hexdigest()[:20]


def names(ident, p):
    """名前として読むもの: ID、*Name、タグ。ポリシー文書や説明文に出てくる cdkpf は証拠にしない"""
    out = [ident] + [v for k, v in p.items() if k.endswith('Name') and isinstance(v, str)]
    for k, v in p.items():
        if 'Tags' in k:
            if isinstance(v, dict):
                out += [f'{a}={b}' for a, b in v.items()]
            elif isinstance(v, list):
                out += [f"{t.get('Key', t.get('TagKey'))}={t.get('Value', t.get('TagValue'))}" for t in v if isinstance(t, dict)]
    return [str(x) for x in out]


def stacks(region):
    """-> 今あるスタック {名前: (ARN, 状態, 作成時刻)} と、cdkpf-* スタック（消えたものも 90 日ぶん）の UUID -> 名前"""
    rc, out = aws('cloudformation', 'list-stacks', '--region', region,
                  '--query', 'StackSummaries[].[StackName,StackId,StackStatus,CreationTime]')
    if rc:
        raise RuntimeError(f'list-stacks ({region}): {reason(out)}')
    live = {n: (a, s, c) for n, a, s, c in out or [] if s != 'DELETE_COMPLETE'}
    uuids = {a.rsplit('/', 1)[1]: n for n, a, _s, _c in out or [] if n.startswith('cdkpf-')}
    return live, uuids


def owned(kind, region, ident, p, live):
    """今あるスタックの持ち物か（誰のスタックでも）。副産物のロググループは、スタック名の頭が一致すれば持ち物とみなす"""
    text = names(ident, p)
    for t in text:
        if t.startswith('aws:cloudformation:stack-name=') and t.split('=', 1)[1] in live:
            return True
    for s in live:
        # 物理名の中のスタック名は切り詰められる（/aws/lambda/cdkpf-pf-cloudwatch-alert-…-DelayFn-xxx）
        if s.startswith('cdkpf-') and any(s[:30] in t for t in text):
            return True
    if kind == 'AWS::EC2::Volume':  # 付いているあいだはインスタンスの一部。インスタンスのほうが残りとして見える
        rc, out = aws('ec2', 'describe-volumes', '--region', region, '--volume-ids', ident, '--query', 'Volumes[0].State')
        if rc == 0 and out == 'in-use':
            return True
    cands = dict.fromkeys([ident, *ident.split('|'), re.split(r'[/:]', ident)[-1]])
    for c in cands:
        rc, out = aws('cloudformation', 'describe-stack-resources', '--region', region, '--physical-resource-id', c,
                      '--query', 'StackResources[].StackName')
        if rc == 0 and any(n in live for n in out or []):
            return True
    return False


def evidence(kind, region, ident, p, uuids, new, args, literals, fixtures):
    text = names(ident, p)
    if any(STRONG.search(t) for t in text) or any(u in uuids for t in text for u in UUID.findall(t)):
        return 'strong'
    if new and any(t in literals.get(kind, ()) for t in text):
        return 'run'
    if new and args.baseline and not args.stacks and created_by_run(region, ident):
        return 'run'
    if any(WEAK.search(t) for t in text):
        return 'weak'
    if alike(kind, ident, p, fixtures):
        return 'alike'
    return 'none' if new else None


def created_by_run(region, ident):
    """CloudTrail のイベント履歴で、作ったのが月次のロールか。引けなければ「分からない」= 消さない"""
    for c in dict.fromkeys([ident, re.split(r'[/:|]', ident)[-1]]):
        with TRAIL:  # LookupEvents は 1 秒 2 回まで
            rc, out = aws('cloudtrail', 'lookup-events', '--region', region, '--max-items', '50',
                          '--lookup-attributes', f'AttributeKey=ResourceName,AttributeValue={c}', '--query', 'Events[].CloudTrailEvent')
            time.sleep(0.5)
        for raw in (out or []) if rc == 0 else []:
            e = props(raw)
            who = json.dumps(e.get('userIdentity') or {})
            if CREATES.match(e.get('eventName', '')) and f'/{PRINCIPAL}' in who:
                return True
    return False


def read(kind, region, ident):
    """今のプロパティ。もう無い（一覧の遅れ、削除待ちのキー）なら None"""
    if kind in CLI_KINDS:
        st, val = list_one(kind, region, None)
        return dict(val).get(ident) if st == 'ok' else {}
    if kind == 'AWS::KMS::Key':
        rc, out = aws('kms', 'describe-key', '--region', region, '--key-id', ident, '--query', 'KeyMetadata.KeyState')
        if rc == 0 and out in ('PendingDeletion', 'PendingReplicaDeletion'):
            return None
    rc, out = aws('cloudcontrol', 'get-resource', '--region', region, '--type-name', kind, '--identifier', ident,
                  '--query', 'ResourceDescription.Properties')
    if rc == 0:
        p = props(out)
        # IoT のドメイン設定は、無効にしてから 7 日たたないと消せない（sweep.sh が無効にして待っている）
        return None if kind == 'AWS::IoT::DomainConfiguration' and p.get('DomainConfigurationStatus') == 'DISABLED' else p
    return None if re.search(r'ResourceNotFound|NotFoundException|does not exist', out) else {}


def delete(kind, region, ident):
    """-> None（消えた）か、消せなかった理由"""
    if kind in CLI_KINDS:
        rc, out = aws(*CLI_KINDS[kind][3], ident, '--region', region)
        return None if rc == 0 or 'NotFound' in out else out[:200]
    rc, out = aws('cloudcontrol', 'delete-resource', '--region', region, '--type-name', kind, '--identifier', ident,
                  '--query', 'ProgressEvent')
    if rc:
        return None if 'NotFound' in out else out[:200]
    out = out or {}
    deadline = time.time() + int(os.environ.get('CDKPF_DELETE_BUDGET', '900'))
    while out.get('OperationStatus') in ('PENDING', 'IN_PROGRESS'):
        if time.time() > deadline:
            return 'still deleting'
        time.sleep(5)
        rc, nxt = aws('cloudcontrol', 'get-resource-request-status', '--region', region, '--request-token', out['RequestToken'],
                      '--query', 'ProgressEvent')
        if rc:
            return nxt[:200]
        out = nxt
    if out.get('OperationStatus') == 'SUCCESS' or out.get('ErrorCode') == 'NotFound':
        return None
    return f"{out.get('ErrorCode')}: {out.get('StatusMessage')}"[:200]


def template_literals(paths):
    """{型: テンプレートに文字列で書いた *Name}"""
    out = {}
    for path in paths:
        with open(path) as fh:
            for r in (json.load(fh).get('Resources') or {}).values():
                for k, v in (r.get('Properties') or {}).items():
                    if k.endswith('Name') and isinstance(v, str) and len(v) >= 4:
                        out.setdefault(r['Type'], set()).add(v)
    return out


def finish_stacks(path, say):
    """包んだコマンドが作ったスタック（1 行 1 ARN）を片付ける。途中で殺されたときの受け皿"""
    if not path or not os.path.exists(path):
        return
    with open(path) as fh:
        arns = [ln.strip() for ln in fh if ln.strip().startswith('arn:')]
    for arn in dict.fromkeys(arns):
        region, name = arn.split(':')[3], arn.split('/')[1]
        q = ('cloudformation', 'describe-stacks', '--region', region, '--stack-name', arn, '--query', 'Stacks[0].StackStatus')
        rc, st = aws(*q)
        if (rc == 0 and st == 'DELETE_COMPLETE') or (rc and 'does not exist' in st):
            continue
        if not (rc == 0 and st == 'DELETE_FAILED'):  # DELETE_FAILED は verify-rule.sh が撃ち直し終えたもの
            aws('cloudformation', 'delete-stack', '--region', region, '--stack-name', arn)
            subprocess.run(['aws', 'cloudformation', 'wait', 'stack-delete-complete', '--region', region, '--stack-name', arn],
                           capture_output=True, env=ENV)
            rc, st = aws(*q)
        if rc == 0 and st == 'DELETE_COMPLETE':
            print(f'sweep: deleted the stack {name} ({region}) that the run left behind')
        else:
            say(f'stack {name} ({region}) is still there: {st if rc == 0 else reason(st)}')


def label(kind, ident, ev):
    # alike は、識別子がフィクスチャの名前そのものなら出してよい。ARN や URL には、ほかの名前が混じる
    hide = ev == 'none' or (ev == 'alike' and re.search(r'[/:|]', ident))
    if PUBLIC and hide and not OPAQUE.match(ident):
        return f'{kind} <name withheld, sha256 {digest((kind, ident))}>'
    return f'{kind} {ident}'


def keep(kind, ident, p):
    if kind == 'AWS::IAM::Role' and ident.startswith('AWSServiceRoleFor'):
        return True  # サービスリンクロール。アカウントに 1 つで他の用途と共有、課金なし
    return any(KEEP.match(f'{kind}|{t}') for t in names(ident, p))


def cmd_snapshot(args):
    tasks = list(tasks_for(args.types, args.regions, not args.template))
    found, blind, errors = list_all(tasks)
    if too_blind(tasks, errors):
        return 4
    with open(args.out, 'w') as fh:
        json.dump({'at': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'ids': sorted(digest(k) for k in found),
                   'errors': sorted(errors)}, fh)
    print(f'snapshot: {len(found)} resources, {len(tasks)} lists, {len(blind)} need a parent or do not exist there, {len(errors)} failed')
    return 0


def too_blind(tasks, errors):
    # 認証や権限が無いと全部が空に見える。「何も残っていない」と区別がつかないので先に言う（リージョンごとに見る）
    bad = False
    for region in sorted({t[1] for t in tasks}):
        total = len({t[0] for t in tasks if t[1] == region})
        why = [v for k, v in errors.items() if k.endswith(f'|{region}')]
        if len(why) * 2 > total:
            print(f'LEFTOVER: could not check for leftovers in {region}: {len(why)} of {total} lists failed ({max(set(why), key=why.count)})')
            bad = True
    return bad


def cmd_check(args):
    left = []

    def say(msg):
        left.append(msg)
        print(f'LEFTOVER: {msg}', flush=True)

    base = None
    if args.baseline:
        try:
            with open(args.baseline) as fh:
                base = json.load(fh)
        except (OSError, ValueError):
            say('no snapshot from before the run: only resources with cdkpf in their name were checked')
    args.baseline = base
    finish_stacks(args.stacks, say)

    live, uuids = {}, {}

    def read_stacks():
        for r in args.regions:
            live[r], u = stacks(r)
            uuids.update(u)

    if not args.template:  # 消えたスタックも含めて 1 万本を超えるので、1 ルールだけのときは要るまで引かない
        read_stacks()
    now = datetime.datetime.now(datetime.timezone.utc)
    if not args.template:
        for r, ss in live.items():
            for n, (_a, st, created) in sorted(ss.items()):
                if not n.startswith('cdkpf-'):
                    continue
                at = datetime.datetime.fromisoformat(created.replace('Z', '+00:00'))
                started = base and args.stacks and at >= datetime.datetime.fromisoformat(base['at'])
                if started or (now - at).total_seconds() > STACK_MAX_AGE:
                    say(f'stack {n} ({r}) is still there: {st}, created {created}')

    tasks = list(tasks_for(args.types, args.regions, not args.template))
    found, blind, errors = list_all(tasks)
    if too_blind(tasks, errors):
        return 4
    before = set(base['ids']) if base else None
    literals = template_literals(args.template)
    fixtures = {} if args.stacks else fixture_names()  # 1 コマンドを包んだときは、前からあるものは見ない
    unread = [k for k, why in sorted(errors.items()) if base and k not in base['errors']]
    if unread:
        say(f'could not list {len(unread)} kinds that were readable before the run: {", ".join(unread[:10])}')

    # 1 周目: 一覧だけで絞る。前に無かったものと、名前に cdkpf が出るもの。一覧が名前を返さない型は中身も読む
    cands = []
    lookup = []
    for key, p in found.items():
        kind, _r, ident = key
        new = before is not None and digest(key) not in before and f'{kind}|{key[1]}' not in base['errors']
        named = any(WEAK.search(t) or any(u in uuids for u in UUID.findall(t)) for t in names(ident, p)) or alike(kind, ident, p, fixtures)
        if new or (named and not args.stacks):  # 1 コマンドを包んだときは、そのあいだに現れたものだけを見る
            cands.append((key, new))
        elif not base and not args.template and kind not in CLI_KINDS and kind not in NO_READ and not any(k.endswith('Name') for k in p):
            lookup.append(key)
    with concurrent.futures.ThreadPoolExecutor(JOBS) as ex:
        for key, p in zip(lookup, ex.map(lambda k: read(*k), lookup)):
            if p and (any(WEAK.search(t) for t in names(key[2], p)) or alike(key[0], key[2], p, fixtures)):
                cands.append((key, False))
    if cands and SETTLE:
        time.sleep(SETTLE)  # 作成中・削除中のものと、一覧の遅れを落ち着かせる
    if cands:
        read_stacks()  # 一覧を引いているあいだに始まったスタックの持ち物を消さない

    # 2 周目: 1 つずつ今の姿を読み、持ち主と証拠を確かめる
    def judge(cand):
        key, new = cand
        kind, region, ident = key
        p = read(kind, region, ident)
        if p is None:
            return None
        p = {**found[key], **p}
        if keep(kind, ident, p) or owned(kind, region, ident, p, live[region]):
            return None
        ev = evidence(kind, region, ident, p, uuids, new, args, literals, fixtures)
        if ev is None or (ev == 'none' and kind in CHURN):
            return None
        ours = ev in ('strong', 'run') or (ev == 'weak' and new and args.stacks)
        return key, ev, args.delete and ours

    def reclaim(item):
        key = item[0]
        why = delete(*key)
        return why or (None if read(*key) is None else 'still listed after the delete')

    # 月次のあとはロググループだけで数百になるので並べて回す
    with concurrent.futures.ThreadPoolExecutor(JOBS) as ex:
        todo = [t for t in ex.map(judge, sorted(cands, key=lambda c: c[0])) if t]
    # 依存の順は種類ごとに書かず、消えなかったものを回し直す
    why = {}
    pending = [t for t in todo if t[2]]
    for n in range(3):
        time.sleep(n * SETTLE / 2)
        with concurrent.futures.ThreadPoolExecutor(JOBS) as ex:
            why = dict(zip([t[0] for t in pending], ex.map(reclaim, pending)))
        for key, err in why.items():
            if err is None:
                print(f'sweep: reclaimed {key[0]} {key[2]} ({key[1]})', flush=True)
        pending = [t for t in pending if why[t[0]]]
        if not pending:
            break
    for key, _ev, _d in pending:
        say(f'{key[0]} {key[2]} ({key[1]}) could not be deleted: {why[key]}')
    for key, ev, d in todo:
        if not d:
            note = {'none': 'appeared during the run, nothing ties it to the verification; not deleted',
                    'alike': 'named like a fixture, nothing else ties it to the verification; not deleted',
                    'weak': 'named cdkpf, not from a bench stack; not deleted'}.get(ev, 'not deleted (no --delete)')
            say(f'{label(key[0], key[2], ev)} ({key[1]}) {note}')

    print(f'check: {len(found)} resources in {len(tasks)} lists, {len(left)} leftovers')
    if errors:
        # 毎回読めないもの（このアカウントで使えないサービスなど）は残りとは数えないが、見えていないことは言う
        print(f'check: not covered, the list call fails: {", ".join(f"{k} {v}" for k, v in sorted(errors.items()))}')
    return 3 if left else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('cmd', choices=['snapshot', 'check'])
    ap.add_argument('--out')
    ap.add_argument('--baseline')
    ap.add_argument('--stacks', help='file with one stack ARN per line, written by the wrapped command')
    ap.add_argument('--template', action='append', default=[])
    ap.add_argument('--delete', action='store_true')
    ap.add_argument('--regions', default=','.join(REGIONS))
    args = ap.parse_args()
    args.regions = args.regions.split(',')
    args.types = template_types(args.template) if args.template else all_types()
    if args.cmd == 'snapshot' and not args.out:
        ap.error('snapshot needs --out')
    try:
        return cmd_snapshot(args) if args.cmd == 'snapshot' else cmd_check(args)
    except RuntimeError as e:  # スタックの一覧が引けないと、誰の持ち物か確かめられない
        print(f'LEFTOVER: could not check for leftovers: {e}')
        return 4


if __name__ == '__main__':
    sys.exit(main())
