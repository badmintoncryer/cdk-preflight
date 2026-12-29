import { awscdk, DependencyType, github, javascript, JsonPatch } from 'projen';
const project = new awscdk.AwsCdkConstructLibrary({
  author: 'Kazuho CryerShinozuka',
  authorAddress: 'malaysia.cryer@gmail.com',
  cdkVersion: '2.267.0',
  // 下限に固定した devDependency を自動で足させない（開発用の版は下の addDependency で別に決める）。
  peerDependencyOptions: { pinnedDevDependency: false },
  defaultReleaseBranch: 'main',
  // 0.x を卒業して 1.0.0 から出す。1.x に入った後は何もしない。
  minMajorVersion: 1,
  jsiiVersion: '~6.0.0',
  name: 'cdk-preflight',
  projenrcTs: true,
  // Yarn Classic (v1) はメンテナンスモードのため pnpm に移行する (#504)。
  // バージョンは projen 既定のままにし、package.json の packageManager で固定する。
  packageManager: javascript.NodePackageManager.PNPM,
  pnpmOptions: {
    workspaceYamlOptions: {
      // jsii の bundledDeps (@aws-sdk 群) は `pnpm pack` が isolated 配置では
      // 扱えない (ERR_PNPM_BUNDLED_DEPENDENCIES_WITHOUT_HOISTED) ため、
      // node_modules 配置だけ hoisted に倒す。依存の解決自体は lockfile で固定される。
      nodeLinker: 'hoisted', // projen 0.105 で enum が消え any になった
    },
  },
  repositoryUrl: 'https://github.com/badmintoncryer/cdk-preflight.git',
  description: 'Catch deploy-time CloudFormation failures at synth time: a Rego rule pack for constraints that resource schemas miss, injected into the AWS CDK built-in validator',
  keywords: [
    'aws',
    'cdk',
    'aws-cdk',
    'validation',
    'cloudformation',
    'rego',
    'preflight',
    'linter',
    'policy-validation',
    'fail-fast',
  ],
  gitignore: ['*.js', '*.d.ts', '!test/.*.snapshot/**/*', '.tmp'],
  jestOptions: {
    jestConfig: {
      // カバレッジは誰も読んでいない（アップロード先もバッジも無い）のに jest の半分以上を食っていた。
      // v8 はプロセス内の全 JS（node_modules の検証エンジンを含む）を計測し、
      // coveragePathIgnorePatterns はレポート時に捨てるだけ。ルール表 1 シャードが 94s -> 40s。
      collectCoverage: false,
      // 取り出した共通ルールのテストは、そちらのリポジトリで回る
      testPathIgnorePatterns: ['/node_modules/', '/\\.rules/'],
      modulePathIgnorePatterns: ['<rootDir>/\\.rules/'],
    },
  },
  devDeps: [
    'yaml',
  ],
  // checkQuotas: true のときだけ子プロセス（src/private/quota-worker.ts）が読む。jsii のパッケージは
  // jsii でない依存を同梱しないと Python から解決できないので bundledDeps にする。
  bundledDeps: [
    '@aws-sdk/client-cloudformation',
    '@aws-sdk/client-ec2',
    '@aws-sdk/client-lambda',
    '@aws-sdk/client-service-quotas',
    '@aws-sdk/client-sts',
  ],
  releaseToNpm: true,
  packageName: 'cdk-preflight',
  npmTrustedPublishing: true,
  workflowNodeVersion: '26',
  publishToPypi: {
    distName: 'cdk-preflight',
    module: 'cdk_preflight',
    trustedPublishing: true,
  },
  // AGENTS.md / llms.txt / 同梱スキルは製品の一部であり docs PR が日常的に発生するため、
  // projen 既定の feat/fix/chore に docs を加える
  githubOptions: {
    pullRequestLintOptions: {
      // 2026-12-02 から公開リポジトリでは pull_request_target が既定でブロックされ、
      // pull-request-lint が毎回 startup_failure になっていたので pull_request で動かす
      trigger: github.PullRequestLintTrigger.PULL_REQUEST,
      semanticTitleOptions: {
        types: ['feat', 'fix', 'chore', 'docs'],
      },
    },
  },
  // projen 既定の upgrade-main は peter-evans/create-pull-request に PAT
  // (PROJEN_GITHUB_TOKEN) が要り、未設定なので毎回 "Input 'token' not supplied" で
  // 落ちていた。PAT を持たない方針にしたので依存更新は Dependabot に寄せる。
  depsUpgrade: false,
  dependabot: true,
  dependabotOptions: {
    // versioningStrategy は projen 既定の LOCKFILE_ONLY のまま。package.json は
    // projen が .projenrc.ts から生成するので、直接書き換えられると build が落ちる。
    scheduleInterval: github.DependabotScheduleInterval.WEEKLY,
    labels: ['dependencies'],
    // PR 1 本にまとめる。ルール追加 PR と違って中身を個別に見る価値が薄い。
    groups: { all: { patterns: ['*'] } },
  },
});

// Dependabot の github-actions は入れない。.github/workflows/*.yml は projen の生成物なので、
// Dependabot が uses: を書き換えても build の `npx projen` で元に戻り、self-mutation 検知で落ちる。
// さらに Dependabot 起動の run には PROJEN_GITHUB_TOKEN が渡らず、self-mutation の push もできない。
// Action の版は projen 本体の更新（npm 側では ignore しているので手で上げる）に任せる。

// cdkVersion は peerDependency の下限と開発用の版を同時に決めるが、この 2 つは切り離す。
// 下限は据え置いて古いエンジンの利用者にもルールを届けつつ、開発と CI は最新のエンジンで回して
// 「エンジンが追いついたルール」（meta.yaml#supersededBy）を最初に見つける（AGENTS.md「Rule lifecycle」）。
project.deps.removeDependency('aws-cdk-lib', DependencyType.BUILD);
project.deps.addDependency('aws-cdk-lib@2.278.0', DependencyType.BUILD);
project.deps.addDependency('constructs@10.5.1', DependencyType.BUILD);

// ルールは https://github.com/badmintoncryer/aws-preflight-rules にある。どの commit を載せるかは rules.lock.json に
// 書いてあり、scripts/fetch-rules.sh が .rules/ に取り出して束ねる。src/rules.generated.ts と data/api（AWS API の
// 制約。npm には載る）はその束から決定的に作られ preCompile で必ず生成されるので、コミットしない。
// `gitignore:` オプションではなくここで足すこと: あちらは出力の先頭に並ぶので、
// 後から来る `!/src/` に打ち消される（.gitignore は最後にマッチした行が勝つ）。
project.gitignore.exclude('/src/rules.generated.ts', '/.rules/', '/data/');

const fetchRules = project.addTask('fetch-rules', {
  exec: 'bash scripts/fetch-rules.sh',
  description: 'check out the rules pinned in rules.lock.json and pack them into .rules/dist/rules.json',
});
const bundleRules = project.addTask('bundle-rules', {
  description: 'generate src/rules.generated.ts from the pinned rules',
});
bundleRules.spawn(fetchRules);
bundleRules.exec('ts-node --project test/tsconfig.json scripts/bundle-rules.ts');
project.preCompileTask.spawn(bundleRules);
project.postCompileTask.exec('node scripts/drop-source-map.cjs');

// コミット対象の docs/rules.md と README（バッジ・リソース表）を書くのはこのタスクだけ。
// main では release の self mutation がこれを回して数字を合わせる。
const bundleDocs = project.addTask('bundle-docs', {
  description: 'regenerate docs/rules.md and the generated parts of README.md',
});
bundleDocs.spawn(fetchRules);
bundleDocs.exec('ts-node --project test/tsconfig.json scripts/bundle-rules.ts --docs');

// `npx cdk-preflight init` codemod
project.package.addBin({ 'cdk-preflight': 'lib/cli.js', 'cdkpf': 'lib/cli.js' });

// projen 0.103 は legacy .eslintrc.json を生成するが eslint は ^9 のため、
// v9 のレガシー設定サポートを明示的に有効化する
project.tasks.tryFind('eslint')!.env('ESLINT_USE_FLAT_CONFIG', 'false');

// 生成物とベンチの取り扱い
project.addPackageIgnore('/.rules/');
project.addPackageIgnore('/rules.lock.json');
project.addPackageIgnore('/bench/');
project.addPackageIgnore('/scripts/');
project.addPackageIgnore('/assets/');

project.gitignore.addPatterns('/bench/out/');

// The pull request report Action (action.yml) runs from the repository, not from npm.
project.npmignore?.exclude('/action/', '/action.yml');

// 公開される tarball の smoke test。テストは全部 src/ を import しているので、
// パッケージング側の壊れ（exports の漏れ、lib/rules.generated の解決失敗）は
// ここでしか出ない。ローカルでは `CI=true npx projen package:js && npx projen smoke`。
project.addTask('smoke', {
  description: 'Install the packed tarball into a scratch CDK app and check that enforce still fires',
  exec: 'bash scripts/smoke.sh dist/js/*.jsii.tgz',
});
// build の成果物（dist/js/*.tgz）を使い回す。checkout は dist を消さないよう .repo に出す。
project.buildWorkflow!.addPostBuildJob('package-smoke', {
  runsOn: ['ubuntu-latest'],
  permissions: { contents: github.workflows.JobPermission.READ },
  steps: [
    {
      name: 'Setup Node.js',
      uses: 'actions/setup-node@v7.0.0',
      with: { 'node-version': '26' },
    },
    github.WorkflowSteps.checkout({
      with: {
        path: '.repo',
        ref: '${{ github.event.pull_request.head.sha }}',
        repository: '${{ github.event.pull_request.head.repo.full_name }}',
      },
    }),
    { name: 'Smoke test the packed tarball', run: 'bash .repo/scripts/smoke.sh dist/js/*.jsii.tgz' },
    // peer の下限。エンジンの同梱や検証 API の形が古い版で変わっていないかをここで見る
    {
      name: 'Smoke test at the aws-cdk-lib peer floor',
      run: 'bash .repo/scripts/smoke.sh dist/js/*.jsii.tgz',
      env: { CDK_VERSION: project.cdkVersion.replace(/^\^/, '') },
    },
  ],
});

// ---- rules-update: 共通ルールの main が進んでいたら、載せる commit を進める PR を毎日 1 本だけ出す（あれば更新する）。
// マージは人がする。マージすると release が新しい版を出す。
// GITHUB_TOKEN で作った PR は pull_request の workflow を起こさないので、build は workflow_dispatch で起こす。
const rulesUpdate = new github.GithubWorkflow(project.github!, 'rules-update', {
  limitConcurrency: true,
  concurrencyOptions: { group: 'rules-update', cancelInProgress: false },
});
rulesUpdate.on({
  schedule: [{ cron: '43 20 * * *' }],
  workflowDispatch: {},
});
rulesUpdate.addJob('update', {
  runsOn: ['ubuntu-latest'],
  timeoutMinutes: 30,
  permissions: {
    contents: github.workflows.JobPermission.WRITE,
    pullRequests: github.workflows.JobPermission.WRITE,
    actions: github.workflows.JobPermission.WRITE,
  },
  steps: [
    github.WorkflowSteps.checkout({ with: { ref: 'main' } }),
    { name: 'Setup pnpm', uses: 'pnpm/action-setup@v6.1.1', with: { version: '10.33.0' } },
    { name: 'Setup Node.js', uses: 'actions/setup-node@v7.0.0', with: { 'node-version': '26' } },
    { name: 'Install dependencies', run: 'pnpm install --frozen-lockfile' },
    { name: 'Move to the newest rules', run: 'bash scripts/update-rules.sh "$RUNNER_TEMP/pull-request.md"' },
    {
      name: 'Open or update the pull request',
      env: { GH_TOKEN: '${{ github.token }}', BRANCH: 'rules/update' },
      run: [
        'f="$RUNNER_TEMP/pull-request.md"',
        '[ -f "$f" ] || exit 0',
        'title=$(head -1 "$f")',
        'tail -n +3 "$f" > "$RUNNER_TEMP/body.md"',
        'git config user.name "github-actions[bot]"',
        'git config user.email "41898282+github-actions[bot]@users.noreply.github.com"',
        'git switch -c "$BRANCH"',
        'git commit -am "$title"',
        'git push --force origin "$BRANCH"',
        'if [ -n "$(gh pr list --head "$BRANCH" --state open --json number --jq \'.[].number\')" ]; then',
        '  gh pr edit "$BRANCH" --title "$title" --body-file "$RUNNER_TEMP/body.md"',
        'else',
        '  gh pr create --head "$BRANCH" --base main --title "$title" --body-file "$RUNNER_TEMP/body.md"',
        'fi',
        'gh workflow run build.yml --ref "$BRANCH"',
      ].join('\n'),
    },
  ],
});
// release の `git diff --exit-code` は、ルール追加 PR が並行マージされると必ず落ちる。
// 各ブランチは自分の base で README のルール数バッジを再生成するので、2 本続けて
// マージされた main では README だけが古い数字で残る（例: #167 と #169 → 1849 vs 1918）。
//
// そこで release 本体の前に bundle-rules を回してローカル commit だけ作り、push は
// ジョブの最後まで遅らせる。release ステップ時点で tree は綺麗なので diff チェックを
// 通り、リモートの main は未変更なので projen 既定のガード
// （latest_commit == github.sha）も通って publish がそのまま走る。
// push が GITHUB_TOKEN で release を再トリガーしないことが、ここでは逆に好都合
// （二重 release にならない）。PAT は不要。
const selfMutationCommit: github.workflows.JobStep = {
  name: 'Self mutation',
  run: [
    'npx projen bundle-docs',
    'if ! git diff --ignore-space-at-eol --exit-code; then',
    '  git add -A',
    '  git commit -m "chore: self mutation"',
    'fi',
  ].join('\n'),
};
// ponytail: タグは projen 生成のまま $GITHUB_SHA（= self mutation の 1 つ手前）を指す。
// ずれるのは README のバッジ 1 行だけなので放置。気になったら release_github の
// --target も差し替える。
const selfMutationPush: github.workflows.JobStep = {
  name: 'Push self mutation',
  // ジョブ中に人間が main を進めると push が弾かれる。バッジ再生成は冪等なので
  // 次の release が同じ差分を作り直す。publish 済みのランを赤くする方が損。
  // dry run では公開しないのと同じく、main にも書かない
  if: '${{ !inputs.dry_run }}',
  env: { REF: '${{ github.ref_name }}' },
  run: 'git push origin "HEAD:$REF" || echo "push rejected (main moved) - the next release redoes it"',
};
// projen 生成の `release` ステップの直前（= Install dependencies の後）に commit を差し込み、
// push は steps の末尾に足す。添字は名前から引く。固定の 4 にしていた頃、pnpm 移行（#510）で
// Setup pnpm が 1 段増えて commit が Install の前に入り、ts-node が無くて release が落ち続けた。
const releaseWorkflow = project.github!.tryFindWorkflow('release')!;
const releaseStepIndex = (releaseWorkflow.getJob('release') as github.workflows.Job).steps
  .findIndex((s) => s.name === 'release');
if (releaseStepIndex < 0) throw new Error('release workflow: the `release` step was not found');
releaseWorkflow.file!.patch(
  JsonPatch.add(`/jobs/release/steps/${releaseStepIndex}`, selfMutationCommit),
  JsonPatch.add('/jobs/release/steps/-', selfMutationPush),
);

// Action はタグでなく commit で固定する（タグは後から差し替えられる）。版は projen が選んだもののまま。
// projen を上げて版が変わったら、ここも合わせる。合っていない Action はタグのまま workflow に出る。
const pins: Record<string, string> = {
  'actions/setup-node@v7.0.0': 'actions/setup-node@820762786026740c76f36085b0efc47a31fe5020',
  'actions/setup-node@v7.2.0': 'actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce',
  'actions/setup-python@v7.1.0': 'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0',
  'amannn/action-semantic-pull-request@v6.1.4': 'amannn/action-semantic-pull-request@66e72920af32222769c386d81f89656ebcb6d6d5',
  'pnpm/action-setup@v6.1.1': 'pnpm/action-setup@73e46992e05b19abd31f2f3c20e0e7370d762115',
};
for (const [tag, commit] of Object.entries(pins)) project.github!.actions.set(tag, commit);

project.synth();
