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
  gitignore: ['*.js', '*.d.ts', '!test/.*.snapshot/**/*', '.tmp', '!/rules/logs/'],
  jestOptions: {
    jestConfig: {
      // カバレッジは誰も読んでいない（アップロード先もバッジも無い）のに jest の半分以上を食っていた。
      // v8 はプロセス内の全 JS（node_modules の検証エンジンを含む）を計測し、
      // coveragePathIgnorePatterns はレポート時に捨てるだけ。ルール表 1 シャードが 94s -> 40s。
      collectCoverage: false,
      // omission ラチェット（test/omission.shard*.test.ts）は build の jest から外し、
      // 下の専用ジョブが matrix で並列に回す。ジョブ側は CLI の --testPathIgnorePatterns で
      // この除外を上書きしてシャードファイルだけを実行する。
      testPathIgnorePatterns: ['/node_modules/', '/test/omission\\.shard\\d+\\.test\\.ts$'],
    },
  },
  devDeps: [
    'yaml',
    // Service models that the refresh tests of hand-written allow-lists read (rules/_lists.yaml).
    '@aws-sdk/client-glue@^3',
    '@aws-sdk/client-route-53@^3',
    '@aws-sdk/client-s3@^3',
    '@aws-sdk/client-sesv2@^3',
    // emulator-sweep の S3 通知ファミリーが、エミュレータの中に通知先（SNS / SQS / Lambda の実行ロール）を作る。
    '@aws-sdk/client-iam@^3',
    '@aws-sdk/client-sns@^3',
    '@aws-sdk/client-sqs@^3',
    // emulator-sweep の CloudWatch アラーム ファミリー（PutMetricAlarm / PutCompositeAlarm）。
    '@aws-sdk/client-cloudwatch@^3',
    // emulator-sweep の DynamoDB テーブル ファミリー（CreateTable / DescribeTable）。
    '@aws-sdk/client-dynamodb@^3',
    // emulator-sweep の Cognito ユーザープール ファミリーが CreateUserPool / CreateUserPoolClient を呼ぶ。
    '@aws-sdk/client-cognito-identity-provider@^3',
    // emulator-sweep の EventBridge ルール ファミリー（PutRule / PutTargets / DescribeRule / ListTargetsByRule）。
    '@aws-sdk/client-eventbridge@^3',
    // emulator-sweep の CloudWatch Logs ファミリー（CreateLogGroup / PutMetricFilter / PutSubscriptionFilter）と、
    // サブスクリプションの送り先（Kinesis ストリーム / Firehose 配信ストリーム）を先に作るためのクライアント。
    '@aws-sdk/client-cloudwatch-logs@^3',
    '@aws-sdk/client-kinesis@^3',
    '@aws-sdk/client-firehose@^3',
    // emulator-sweep の SSM パラメータ / ドキュメント ファミリー（PutParameter / CreateDocument）。
    '@aws-sdk/client-ssm@^3',
    // emulator-sweep の KMS キー ファミリー（CreateKey / CreateAlias / ReplicateKey と読み戻し）。
    '@aws-sdk/client-kms@^3',
    // emulator-sweep の Step Functions ステートマシン ファミリー（CreateStateMachine / CreateActivity と読み戻し）。
    '@aws-sdk/client-sfn@^3',
    // emulator-sweep の ECR リポジトリ ファミリー（CreateRepository / PutLifecyclePolicy / CreateRepositoryCreationTemplate / PutReplicationConfiguration）。
    '@aws-sdk/client-ecr@^3',
    // emulator-sweep の Secrets Manager ファミリー（CreateSecret / PutResourcePolicy / RotateSecret と読み戻し）。
    '@aws-sdk/client-secrets-manager@^3',
    // emulator-sweep の API Gateway v2 ファミリー（CreateApi / CreateRoute / CreateIntegration / CreateStage / CreateAuthorizer ほかと読み戻し）。
    '@aws-sdk/client-apigatewayv2@^3',
    // emulator-sweep の ECS タスク定義ファミリー（RegisterTaskDefinition / DescribeTaskDefinition / DeleteTaskDefinitions）。
    '@aws-sdk/client-ecs@^3',
    // emulator-sweep の ELBv2 ファミリー（CreateTargetGroup / CreateLoadBalancer / CreateListener / CreateRule と読み戻し）。
    '@aws-sdk/client-elastic-load-balancing-v2@^3',
    '@aws-sdk/client-acm@^3',
    // emulator-sweep の API Gateway REST ファミリー（CreateRestApi / CreateResource / PutMethod / PutIntegration / CreateStage ほかと読み戻し）。
    '@aws-sdk/client-api-gateway@^3',
    // emulator-sweep の AppSync ファミリー（CreateGraphqlApi / StartSchemaCreation / CreateDataSource / CreateResolver / CreateFunction ほかと読み戻し）。
    '@aws-sdk/client-appsync@^3',
    // emulator-sweep の Batch ファミリー（CreateComputeEnvironment / CreateJobQueue / RegisterJobDefinition / CreateSchedulingPolicy と読み戻し）。
    '@aws-sdk/client-batch@^3',
    // emulator-sweep の EC2 Auto Scaling ファミリー（CreateAutoScalingGroup / PutScalingPolicy / PutLifecycleHook / PutWarmPool ほかと読み戻し）。
    '@aws-sdk/client-auto-scaling@^3',
    // emulator-sweep の CloudFront ファミリー（CreateDistribution / CreateCachePolicy / CreateFunction ほかと読み戻し）。
    '@aws-sdk/client-cloudfront@^3',
    // emulator-sweep の RDS ファミリー（CreateDBInstance / CreateDBCluster / パラメータグループ / CreateDBProxy ほかと読み戻し）。
    '@aws-sdk/client-rds@^3',
    // emulator-sweep の CodeBuild ファミリー（CreateProject / CreateReportGroup / ImportSourceCredentials と読み戻し）。
    '@aws-sdk/client-codebuild@^3',
    // emulator-sweep の EKS ファミリー（CreateCluster / CreateNodegroup / CreateFargateProfile / CreateAccessEntry ほかと読み戻し）。
    '@aws-sdk/client-eks@^3',
    // emulator-sweep の OpenSearch Service ドメイン ファミリー（CreateDomain / DescribeDomain / DeleteDomain）。
    '@aws-sdk/client-opensearch@^3',
    // emulator-sweep の VPC Lattice ファミリー（CreateServiceNetwork / CreateService / CreateTargetGroup / CreateListener / CreateRule ほかと読み戻し）。
    '@aws-sdk/client-vpc-lattice@^3',
    // emulator-sweep の ElastiCache ファミリー（CreateReplicationGroup / CreateCacheCluster / CreateUser ほかと読み戻し）。
    '@aws-sdk/client-elasticache@^3',
    // emulator-sweep の EFS ファミリー（CreateFileSystem / CreateMountTarget / CreateAccessPoint と読み戻し）。
    '@aws-sdk/client-efs@^3',
    // emulator-sweep の MSK ファミリー（CreateCluster / CreateClusterV2 / CreateConfiguration / CreateReplicator ほかと読み戻し）。
    '@aws-sdk/client-kafka@^3',
    // emulator-sweep の Network Firewall ファミリー（CreateRuleGroup / CreateFirewallPolicy / CreateTLSInspectionConfiguration と読み戻し）。
    '@aws-sdk/client-network-firewall@^3',
    // emulator-sweep の Cloud Map ファミリー（CreateHttpNamespace / CreatePrivateDnsNamespace / CreateService / RegisterInstance と読み戻し）。
    '@aws-sdk/client-servicediscovery@^3',
    // emulator-sweep の Route 53 Resolver ファミリー（CreateResolverEndpoint / CreateResolverRule / CreateFirewallRuleGroup ほかと読み戻し）。
    '@aws-sdk/client-route53resolver@^3',
    // emulator-sweep の Verified Permissions ファミリー（CreatePolicyStore / PutSchema / CreatePolicy / CreatePolicyTemplate / CreateIdentitySource ほかと読み戻し）。
    '@aws-sdk/client-verifiedpermissions@^3',
    // emulator-sweep の Application Auto Scaling ファミリー（RegisterScalableTarget / PutScheduledAction / PutScalingPolicy と読み戻し）。
    '@aws-sdk/client-application-auto-scaling@^3',
    // emulator-sweep の AWS Backup ファミリー（CreateBackupVault / CreateBackupPlan / CreateBackupSelection / CreateFramework / CreateReportPlan / CreateRestoreTesting* と読み戻し）。
    '@aws-sdk/client-backup@^3',
    // emulator-sweep の Amazon Bedrock ファミリー（CreateGuardrail / CreateKnowledgeBase / CreateDataSource / CreateFlow / CreatePrompt ほかと読み戻し）。
    '@aws-sdk/client-bedrock@^3',
    '@aws-sdk/client-bedrock-agent@^3',
    '@aws-sdk/client-bedrock-data-automation@^3',
    '@aws-sdk/client-s3vectors@^3',
    // emulator-sweep の WAFv2 ファミリー（CreateIPSet / CreateRegexPatternSet / CreateRuleGroup / CreateWebACL / PutLoggingConfiguration / AssociateWebACL と読み戻し）。
    '@aws-sdk/client-wafv2@^3',
    // emulator-sweep の MediaConvert ファミリー（CreateQueue / CreatePreset / CreateJobTemplate と読み戻し）。
    '@aws-sdk/client-mediaconvert@^3',
    // emulator-sweep の Bedrock AgentCore コントロールプレーン ファミリー（CreateAgentRuntime / CreateMemory / CreateGateway / CreateGatewayTarget ほかと読み戻し）。
    '@aws-sdk/client-bedrock-agentcore-control@^3',
    // emulator-sweep の CodePipeline ファミリー（CreatePipeline / CreateCustomActionType / PutWebhook と読み戻し）。
    '@aws-sdk/client-codepipeline@^3',
    // emulator-sweep の CodeDeploy ファミリー（CreateApplication / CreateDeploymentConfig / CreateDeploymentGroup と読み戻し）。
    '@aws-sdk/client-codedeploy@^3',
    // emulator-sweep の IoT Core ファミリー（CreateTopicRule / CreatePolicy / CreateThing / CreateJobTemplate ほかと読み戻し）。
    '@aws-sdk/client-iot@^3',
    // emulator-sweep の Elastic Beanstalk ファミリー（CreateApplication / CreateApplicationVersion / CreateConfigurationTemplate / CreateEnvironment と読み戻し）。
    '@aws-sdk/client-elastic-beanstalk@^3',
    // emulator-sweep の OpenSearch Serverless ファミリー（CreateSecurityPolicy / CreateAccessPolicy / CreateLifecyclePolicy / CreateCollection ほかと読み戻し）。
    '@aws-sdk/client-opensearchserverless@^3',
    // emulator-sweep の Redshift ファミリー（CreateCluster / CreateClusterParameterGroup / CreateScheduledAction ほか、Serverless の CreateNamespace / CreateWorkgroup と読み戻し）。
    '@aws-sdk/client-redshift@^3',
    '@aws-sdk/client-redshift-serverless@^3',
    // emulator-sweep の Amazon Keyspaces ファミリー（CreateKeyspace / CreateType / CreateTable と読み戻し）。
    '@aws-sdk/client-keyspaces@^3',
    // emulator-sweep の CloudTrail ファミリー（CreateTrail / PutEventSelectors / CreateEventDataStore / CreateChannel / PutResourcePolicy / CreateDashboard と読み戻し）。
    '@aws-sdk/client-cloudtrail@^3',
    // emulator-sweep の Managed Service for Apache Flink ファミリー（CreateApplication / AddApplication* と読み戻し）。
    '@aws-sdk/client-kinesis-analytics-v2@^3',
    // emulator-sweep の Amazon Managed Service for Prometheus ファミリー（CreateWorkspace / CreateRuleGroupsNamespace / PutResourcePolicy / CreateAnomalyDetector ほかと読み戻し）。
    '@aws-sdk/client-amp@^3',
    // emulator-sweep の SES ファミリー（受信ルール系の SES v1 API。v2 は上の client-sesv2）。
    '@aws-sdk/client-ses@^3',
    // emulator-sweep の AWS Config ファミリー（PutConfigRule / PutConfigurationRecorder / PutDeliveryChannel / PutConformancePack / PutConfigurationAggregator / PutRemediationConfigurations と読み戻し）。
    '@aws-sdk/client-config-service@^3',
    // emulator-sweep の CloudWatch Synthetics ファミリー（CreateCanary / CreateGroup / AssociateResource と読み戻し）。
    '@aws-sdk/client-synthetics@^3',
    // emulator-sweep の DocumentDB ファミリー（CreateDBCluster / CreateDBInstance / パラメータ・サブネットグループ・イベント購読と読み戻し）。
    '@aws-sdk/client-docdb@^3',
    // emulator-sweep の Neptune ファミリー（CreateDBCluster / CreateDBInstance / パラメータ・サブネットグループ・GlobalCluster と読み戻し）。
    '@aws-sdk/client-neptune@^3',
    // emulator-sweep の Athena ファミリー（CreateWorkGroup / CreateDataCatalog / CreateNamedQuery / CreatePreparedStatement / CreateCapacityReservation と読み戻し）。
    '@aws-sdk/client-athena@^3',
    // emulator-sweep の MemoryDB ファミリー（CreateCluster / CreateParameterGroup / CreateSubnetGroup / CreateUser / CreateACL / CreateMultiRegionCluster と読み戻し）。
    '@aws-sdk/client-memorydb@^3',
    // emulator-sweep の X-Ray ファミリー（CreateGroup / CreateSamplingRule / PutResourcePolicy / UpdateTraceSegmentDestination / UpdateIndexingRule と読み戻し）。
    '@aws-sdk/client-xray@^3',
    // emulator-sweep の EventBridge Pipes ファミリー（CreatePipe / DescribePipe / DeletePipe）。
    '@aws-sdk/client-pipes@^3',
    // emulator-sweep の Global Accelerator ファミリー（CreateAccelerator / UpdateAcceleratorAttributes / CreateListener / CreateEndpointGroup / CreateCrossAccountAttachment と読み戻し）。
    '@aws-sdk/client-global-accelerator@^3',
    // emulator-sweep の Managed Grafana ファミリー（CreateWorkspace / UpdateWorkspaceAuthentication と読み戻し）。
    '@aws-sdk/client-grafana@^3',
    // emulator-sweep の Route 53 Profiles ファミリー（CreateProfile / AssociateProfile / AssociateResourceToProfile と読み戻し）。
    '@aws-sdk/client-route53profiles@^3',
    // emulator-sweep の DocumentDB Elastic Clusters ファミリー（CreateCluster / GetCluster / DeleteCluster）。
    '@aws-sdk/client-docdb-elastic@^3',
    // emulator-sweep の Transfer Family ファミリー（CreateServer / CreateUser / CreateWorkflow / CreateProfile / ImportCertificate / CreateConnector / CreateAgreement と読み戻し）。
    '@aws-sdk/client-transfer@^3',
    // emulator-sweep の MediaTailor ファミリー（PutPlaybackConfiguration / ConfigureLogsForPlaybackConfiguration / CreateChannel と読み戻し）。
    '@aws-sdk/client-mediatailor@^3',
    // emulator-sweep の Directory Service ファミリー（CreateMicrosoftAD / CreateDirectory / CreateAlias / EnableSso と読み戻し）。
    '@aws-sdk/client-directory-service@^3',
    // emulator-sweep の EventBridge Schemas ファミリー（CreateRegistry / CreateSchema / CreateDiscoverer / PutResourcePolicy と読み戻し）。
    '@aws-sdk/client-schemas@^3',
    // emulator-sweep の Neptune Analytics ファミリー（CreateGraph / CreatePrivateGraphEndpoint と読み戻し）。
    '@aws-sdk/client-neptune-graph@^3',
    // emulator-sweep の CodeStar Notifications ファミリー（CreateNotificationRule と読み戻し。対象の CodeCommit リポジトリもエミュレータに作る）。
    '@aws-sdk/client-codestar-notifications@^3',
    '@aws-sdk/client-codecommit@^3',
    // emulator-sweep の Budgets ファミリー（CreateBudget / CreateBudgetAction と読み戻し）。
    '@aws-sdk/client-budgets@^3',
    // emulator-sweep の Transcribe ファミリー（CreateVocabulary / CreateVocabularyFilter / CreateMedicalVocabulary / CreateCallAnalyticsCategory と読み戻し）。
    '@aws-sdk/client-transcribe@^3',
    // emulator-sweep の DMS ファミリー（CreateEndpoint / CreateReplicationSubnetGroup と読み戻し）。
    '@aws-sdk/client-database-migration-service@^3',
    // emulator-sweep の Billing Conductor ファミリー（管理アカウントにするため CreateOrganization を先に呼ぶ）。
    '@aws-sdk/client-billingconductor@^3',
    '@aws-sdk/client-organizations@^3',
    'z3-solver@^5.5.0',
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

// src/rules.generated.ts は rules/** から決定的に作られ preCompile で必ず生成されるので、コミットしない。
// 追跡していると 3MB の生成物がルール追加 PR すべての diff に乗り、PR 同士が必ず衝突する。
// `gitignore:` オプションではなくここで足すこと: あちらは出力の先頭に並ぶので、
// 後から来る `!/src/` に打ち消される（.gitignore は最後にマッチした行が勝つ）。
project.gitignore.exclude('/src/rules.generated.ts');

// rules/**/rule.rego + meta.yaml を src/rules.generated.ts に束ねる（gitignore 済み・preCompile で毎回生成）
const bundleRules = project.addTask('bundle-rules', {
  exec: 'ts-node --project test/tsconfig.json scripts/bundle-rules.ts',
});
project.preCompileTask.spawn(bundleRules);

// コミット対象の docs/rules.md と README（バッジ・リソース表）を書くのはこのタスクだけ。
// preCompile からは呼ばない: ルール追加 PR がこの 2 つを触らなければ PR 同士は衝突しない。
// main では release の self mutation がこれを回して数字を合わせる。
project.addTask('bundle-docs', {
  exec: 'ts-node --project test/tsconfig.json scripts/bundle-rules.ts --docs',
  description: 'regenerate docs/rules.md and the generated parts of README.md',
});

// `npx cdk-preflight init` codemod
project.package.addBin({ 'cdk-preflight': 'lib/cli.js', 'cdkpf': 'lib/cli.js' });

// projen 0.103 は legacy .eslintrc.json を生成するが eslint は ^9 のため、
// v9 のレガシー設定サポートを明示的に有効化する
project.tasks.tryFind('eslint')!.env('ESLINT_USE_FLAT_CONFIG', 'false');

// 生成物とベンチの取り扱い
project.addPackageIgnore('/rules/');
project.addPackageIgnore('/bench/');
project.addPackageIgnore('/scripts/');
project.addPackageIgnore('/assets/');

// ---- monthly-verify: 全ルールの fail テンプレートを毎月実機デプロイし、
// 制約ドリフト（ルール陳腐化）を検知する。doc-only ルールは対象外。
// 検証アカウントは workload-dev (502761806921)、既定リージョンは ap-northeast-1、
// us-east-1 実測ルールは meta.yaml の benchRegion に従う。
project.gitignore.addPatterns('/bench/out/');

// The pull request report Action (action.yml) runs from the repository, not from npm.
project.npmignore?.exclude('/action/', '/action.yml');

// sweep.sh の残骸回収は AWS 認証が要るので実機では回せない。スタブ版の自己チェックを
// テストに混ぜ、削除分岐が壊れたら CI で落ちるようにする（実 API は叩かない）。
project.testTask.exec('bash bench/sweep.test.sh');

// verify-rule.sh の判定も同じ理由でスタブ版を CI に混ぜる。足場（VPC やロール）が
// アカウントのクォータで倒れたスタックも ROLLBACK_COMPLETE で終わるので、素通しだと
// 嘘の証拠が meta.yaml に焼き付く。
project.testTask.exec('bash bench/verify-rule.test.sh');
project.testTask.exec('bash bench/report.test.sh');
// 残り物の照合（leftovers.py / guard.sh）は、わざと残した偽のアカウントで確かめる
project.testTask.exec('bash bench/leftovers.test.sh');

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

// 実テンプレート回帰（scripts/corpus-sweep.ts）。aws-cdk と aws-solutions-constructs と他のコンストラクトライブラリの
// 統合テストのスナップショット（integ-runner が実際にデプロイしたテンプレート約 4,800 枚）に全ルールを掛け、rules/_corpus-accepted.txt に無い指摘で落とす。
// 誤検知はどれもデプロイ済みのアプリから見つかっていたので、書き手の想定の外の形をここで流す。
const corpus = project.addTask('corpus', {
  description: 'Run every rule over the aws-cdk, aws-solutions-constructs and other construct libraries\' integ snapshots and compare with rules/_corpus-accepted.txt',
});
corpus.spawn(bundleRules);
corpus.exec('bash scripts/fetch-corpus.sh .corpus');
corpus.exec('ts-node --project test/tsconfig.json scripts/corpus-sweep.ts --check .corpus/aws-cdk/packages .corpus/solutions-constructs/source/patterns .corpus/constructs');
project.gitignore.addPatterns('/.corpus/');
// 疑い用のコーパス（scripts/fetch-suspects.sh）。CI では流さない。
project.gitignore.addPatterns('/.suspects/');

// 参照の差し替え回帰（scripts/reference-sweep.ts）。各ルールの pass テンプレートの文字列を 1 つずつ
// Ref / GetAtt に替えて、参照をリテラルと読んで鳴るルールと、参照で実行時エラーになるルールを落とす。
const referenceSweep = project.addTask('reference-sweep', {
  description: 'Replace each string a rule reads with a Ref / GetAtt and compare the firings with rules/_reference-baseline.txt',
});
referenceSweep.spawn(bundleRules);
referenceSweep.exec('ts-node --project test/tsconfig.json scripts/reference-sweep.ts --check', { receiveArgs: true });
// 分岐スイープ（scripts/branch-sweep.ts）。violation ブロックを 1 つずつ残した変異体を fail テンプレートに掛け、
// 実機ゲートで一度も測られない分岐を数える。rules/_branch-baseline.txt より増えたら落とす（新しいルールは 0）。
const branchSweep = project.addTask('branch-sweep', {
  description: 'Count the violation blocks the fail template never reaches and compare with rules/_branch-baseline.txt',
});
branchSweep.spawn(bundleRules);
branchSweep.exec('ts-node --project test/tsconfig.json scripts/branch-sweep.ts --check');
// 変種スイープ（scripts/variant-sweep.ts）。fail テンプレートの種類の値（ProtocolType など）を兄弟に替えても
// 鳴り続ける＝測っていない変種まで主張しているルールを、base から変わったルールについて落とす。
// 凍結は rules/_variant-baseline.txt、意図した主張は meta.yaml の variants。スキーマは CI の手順で取ってくる。
const variantSweep = project.addTask('variant-sweep', {
  description: 'Fail when a rule changed since CDKPF_VARIANT_BASE still fires on a sibling kind its fail template never measured',
});
variantSweep.spawn(bundleRules);
variantSweep.exec('ts-node --project test/tsconfig.json scripts/variant-sweep.ts --check --changed');
// sweep 系は性質の違うチェックの直列だった corpus ジョブを、チェックごとに
// 並列ジョブへ割る (壁時間は最長の reference-sweep で決まっていた)。
// setup (checkout / node / pnpm / install) はジョブごとに約40秒増えるが、
// 直列分の短縮が勝つ。スクリプト側は無改修で、タスクを1つずつ呼ぶだけ。
const sweepJobSteps = (steps: github.workflows.Step[]): github.workflows.Step[] => [
  github.WorkflowSteps.checkout({
    with: {
      ref: '${{ github.event.pull_request.head.ref }}',
      repository: '${{ github.event.pull_request.head.repo.full_name }}',
    },
  }),
  {
    name: 'Setup Node.js',
    uses: 'actions/setup-node@v7.0.0',
    with: { 'node-version': '26' },
  },
  // このジョブは projen 管理外のカスタムジョブなので、生成ジョブに自動で付く
  // Setup pnpm は付かない。install の前に自分で入れる (版は packageManager と揃える)。
  {
    name: 'Setup pnpm',
    uses: 'pnpm/action-setup@v4',
    with: { version: '10.33.0' },
  },
  { name: 'Install dependencies', run: 'pnpm install --frozen-lockfile' },
  ...steps,
];
const buildWorkflow = project.github!.tryFindWorkflow('build')!;
for (const [id, steps] of Object.entries({
  corpus: [
    { name: 'Rules over the integ snapshots', run: 'npx projen corpus' },
  ],
  branch: [
    { name: 'Branches the fail template never reaches', run: 'npx projen branch-sweep' },
  ],
  variant: [
    {
      name: 'Kinds the fail template never measured',
      run: [
        'curl -sSfL -o /tmp/cfn-schema.zip https://schema.cloudformation.us-east-1.amazonaws.com/CloudformationSchema.zip',
        'unzip -q -d /tmp/cfn-schema /tmp/cfn-schema.zip',
        'git fetch -q --depth=1 "https://github.com/${GITHUB_REPOSITORY}" main',
        'npx projen variant-sweep',
      ].join('\n'),
      env: { CDKPF_SCHEMA_DIR: '/tmp/cfn-schema', CDKPF_VARIANT_BASE: 'FETCH_HEAD' },
    },
  ],
} as Record<string, github.workflows.Step[]>)) {
  buildWorkflow.addJob(id, {
    runsOn: ['ubuntu-latest'],
    permissions: { contents: github.workflows.JobPermission.READ },
    steps: sweepJobSteps(steps),
  });
}
// reference-sweep は sweep 群で最長 (379〜478s) なので、サービスをルール数で
// 均等化した4グループに割り、matrix で並列に回す。絞り込みはスクリプト側の
// 引数 (サービス名) で、ベースラインのラチェットもグループの分だけを見る。
// グループの再配分はルール数の増減に合わせてこの表を組み替えるだけ。
const referenceGroups: Record<string, string> = {
  'reference-1': 'batch autoscaling s3 cloudwatch glue apigateway dynamodb iam backup aoss codepipeline cloudformation cloudtrail ssm athena codecommit directoryservice memorydb acm mediatailor budgets fsx',
  'reference-2': 'elbv2 appsync bedrock-agentcore bedrock opensearch route53resolver applicationautoscaling mediaconvert aps iot cassandra stepfunctions docdb kinesis ecr efs kms pipes eventschemas neptunegraph transfer',
  'reference-3': 'route53 cognito cloudfront ec2 firehose verifiedpermissions msk codebuild events logs redshift ses config sns scheduler redshiftserverless secretsmanager globalaccelerator route53profiles transcribe codestarnotifications',
  'reference-4': 'lambda ecs vpclattice eks rds networkfirewall apigatewayv2 servicediscovery elasticbeanstalk codedeploy wafv2 kinesisanalytics elasticache synthetics neptune sqs xray docdbelastic grafana tags bcm dms',
};
buildWorkflow.addJob('reference', {
  runsOn: ['ubuntu-latest'],
  permissions: { contents: github.workflows.JobPermission.READ },
  strategy: {
    matrix: {
      include: Object.entries(referenceGroups).map(([name, services]) => ({ name, services })),
    },
    failFast: false,
  },
  steps: sweepJobSteps([
    { name: 'Rules over references in place of literals', run: 'npx projen reference-sweep -- ${{ matrix.services }}' },
  ]),
});
// satisfiability-scan（dead rule 検知）の CI ジョブ。全ルール（3,511 件）を
// 1 プロセスで回すと Z3 WASM の 2GB 上限で落ちるため、サービス単位の
// プロセスに割り、reference と同じ作法でルール数均等の 4 グループを
// matrix で並列に回す（拡大計測の実測: サービス別 86 プロセス合計 約541秒）。
// report-only: スキャナは元々 exit 0 の設計で、DEAD が出てもジョブは落とさない。
// 代わりにグループごとの集計をジョブサマリに出し、jsonl をアーティファクトに残す。
// 落とさない理由: 拡大計測で検出された DEAD 候補は全件スキャナ側の誤判定で、
// 本物の dead rule はゼロだった。落とす設計だとスキャナのバグで無関係な
// ルール PR が止まる。現在の DEAD は 0 件（裏取り済み）なので、増えれば
// サマリで即分かる。グループの再配分は reference と同様、この表を組み替える。
const satisfiabilityGroups: Record<string, string> = {
  'satisfiability-1': 'batch autoscaling bedrock-agentcore ec2 opensearch route53resolver apigatewayv2 events elasticbeanstalk aoss codepipeline ses config sns scheduler redshiftserverless secretsmanager globalaccelerator route53profiles transcribe codestarnotifications',
  'satisfiability-2': 'elbv2 appsync vpclattice bedrock firehose networkfirewall msk mediaconvert aps iot redshift kinesisanalytics elasticache synthetics neptune sqs xray docdbelastic grafana tags bcm dms',
  'satisfiability-3': 'route53 ecs cloudfront cloudwatch glue dynamodb applicationautoscaling iam backup codedeploy wafv2 cloudformation cloudtrail ssm athena codecommit directoryservice memorydb acm mediatailor budgets fsx',
  'satisfiability-4': 'lambda cognito s3 eks rds verifiedpermissions apigateway codebuild servicediscovery logs cassandra stepfunctions docdb kinesis ecr efs kms pipes eventschemas neptunegraph transfer',
};
buildWorkflow.addJob('satisfiability', {
  runsOn: ['ubuntu-latest'],
  permissions: { contents: github.workflows.JobPermission.READ },
  strategy: {
    matrix: {
      include: Object.entries(satisfiabilityGroups).map(([name, services]) => ({ name, services })),
    },
    failFast: false,
  },
  steps: sweepJobSteps([
    {
      name: 'Scan every rule for dead conditions',
      run: [
        'for svc in ${{ matrix.services }}; do',
        '  npx projen satisfiability-scan -- --scan "rules/$svc" --glob \'pf-*\' --out "bench/out/satisfiability-$svc.jsonl" || echo "::warning::satisfiability-scan failed for $svc"',
        'done',
      ].join('\n'),
    },
    {
      name: 'Summarize verdicts',
      if: 'always()',
      run: [
        '{',
        '  echo "### satisfiability-scan (${{ matrix.name }})"',
        '  echo ""',
        '  echo "| verdict | rules |"',
        '  echo "| --- | ---: |"',
        '  for v in SAT UNKNOWN DEAD; do',
        '    echo "| $v | $(jq -r .verdict bench/out/satisfiability-*.jsonl 2>/dev/null | grep -c "^$v$" || true) |"',
        '  done',
        '  dead=$(jq -r \'select(.verdict == "DEAD") | .rule\' bench/out/satisfiability-*.jsonl 2>/dev/null || true)',
        '  if [ -n "$dead" ]; then',
        '    echo ""',
        '    echo "**DEAD candidates (report-only — triage required; scanner false positives have occurred):**"',
        '    echo "$dead" | while IFS= read -r r; do echo "- $r"; done',
        '  fi',
        '} | tee -a "$GITHUB_STEP_SUMMARY"',
      ].join('\n'),
    },
    {
      name: 'Upload scan results',
      if: 'always()',
      uses: 'actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a',
      with: { name: 'satisfiability-${{ matrix.name }}', path: 'bench/out/satisfiability-*.jsonl' },
    },
  ]),
});

// omission ラチェット（test/omission.shard*.test.ts）は jest 全体の最長ポールだった
// （CI 約424s ≒ 評価約2.6万回が build ジョブの中で直列に乗っていた）ので、build の jest
// から外し（上の testPathIgnorePatterns）、サービスを変異体数で均等化した 4 シャードを
// matrix で並列に回す。シャード表の正は test/omission-table.ts で、matrix のシャード数が
// 表と一致することは structure.test.ts が検査する（ずらすと「回っていないのに緑」になる）。
// 検証内容は無区切りのラチェットと等価：シャードごとの突き合わせの和集合が全体と一致する
// ことは、被覆の完全性（structure.test.ts）とシャード側の範囲絞りで担保する。
buildWorkflow.addJob('omission', {
  runsOn: ['ubuntu-latest'],
  permissions: { contents: github.workflows.JobPermission.READ },
  strategy: {
    matrix: {
      include: [1, 2, 3, 4].map((shard) => ({ shard })),
    },
    failFast: false,
  },
  steps: sweepJobSteps([
    { name: 'Bundle rules', run: 'npx projen bundle-rules' },
    {
      name: 'Omission ratchet shard ${{ matrix.shard }}',
      run: 'npx jest --testPathIgnorePatterns=/node_modules/ --runTestsByPath test/omission.shard${{ matrix.shard }}.test.ts',
    },
    {
      // 事前フィルタ（案C）シャドー検査の集計。予測と実際の棄却の不一致実測で、
      // 有効化（評価スキップ）に進んでよいかの判断材料。ジョブサマリにも出る。
      name: 'Upload omission shadow tally',
      if: 'always()',
      uses: 'actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a',
      with: { name: 'omission-shadow-${{ matrix.shard }}', path: 'omission-shadow-shard${{ matrix.shard }}.json' },
    },
  ]),
});

// ルール不要化（エンジンが追いついた）の検知。AWS 不要・完全ローカル。
// src/rules.generated.ts は gitignore 済みの生成物なので、素の checkout（月次の report ジョブ）には無い。
// 先に作らないと TS2307 でコンパイルが落ちる（2026-09-27 の月次で確認）。
const redundancyScan = project.addTask('redundancy-scan', {
  description: 'List rules the bundled engine now blocks by itself; --bisect [--write] records the engine version they retire at',
});
redundancyScan.spawn(bundleRules);
redundancyScan.exec('ts-node --project test/tsconfig.json scripts/redundancy-scan.ts', { receiveArgs: true });
// ルールの発火可能性（dead rule）の検知。条件のモデル化に Z3（npm の z3-solver、
// WASM）が要る。build ワークフローには下で report-only ジョブとして載せる
// （落とさない理由はジョブ側のコメント参照）。Z3 を初期化できない環境では
// スクリプト側が警告して exit 0 する（redundancy-scan の作法）。
const satisfiabilityScan = project.addTask('satisfiability-scan', {
  description: 'List rules whose violation conditions can never fire (dead rules); needs z3-solver (WASM), report-only',
});
satisfiabilityScan.exec('ts-node --project test/tsconfig.json scripts/satisfiability-scan.ts', { receiveArgs: true });
// ルール間チェック（重複・包含・無合格・排他）。候補ペアの判定は同一サービス内
// 全件で単一プロセス約54分と重いので PR の CI には載せず、下の月次ワークフローで
// サービス別 matrix に割って回す。報告のみ（exit 0）で結果はアーティファクトに残す。
const crossruleScan = project.addTask('crossrule-scan', {
  description: 'List candidate relations between rules (EQUIV/SUBSUMES/COVER/EXCL), diffing candidates against scripts/crossrule-baseline.txt; needs z3-solver (WASM), report-only',
});
crossruleScan.exec('ts-node --project test/tsconfig.json scripts/crossrule-scan.ts', { receiveArgs: true });
// AWS Emulator（版固定、ローカル起動）を一次スクリーニングにした変異 sweep。エミュレータが要るので CI には載せない。
// エミュレータが居なければスクリプト側が案内して exit 0 する（redundancy-scan の作法）。
const emulatorSweep = project.addTask('emulator-sweep', {
  description: 'Mutation sweep against a pinned local AWS Emulator (qualify|mutate|sweep|finish|all); report-only, writes bench/out/emulator-*.jsonl',
});
emulatorSweep.spawn(bundleRules);
emulatorSweep.exec('ts-node --project test/tsconfig.json scripts/emulator-sweep.ts', { receiveArgs: true });
// サービス一覧とシャード数は scripts/plan-services.py に置き、plan ジョブが実行時に
// rules/ を読んで組む。ここで焼き込むと全サービス名が workflow の 1 行に並ぶので、
// サービスを足す PR が毎回その行で衝突する（2026-09-22、#66 の 4 本で踏んだ）。
project.testTask.exec('python3 scripts/plan-services.py --self-test');

const monthlyVerify = new github.GithubWorkflow(project.github!, 'monthly-verify', {
  limitConcurrency: true,
  concurrencyOptions: { group: 'monthly-verify', cancelInProgress: false },
});
monthlyVerify.on({
  schedule: [{ cron: '0 18 1 * *' }], // 毎月1日 18:00 UTC = JST 2日 3:00
  workflowDispatch: {
    inputs: {
      service: {
        description: 'verify a single service (empty = all)',
        required: false,
        type: 'string',
        default: '',
      },
      rules: {
        description: 'verify only these rule ids, space or comma separated (empty = every rule of the selected services)',
        required: false,
        type: 'string',
        default: '',
      },
    },
  },
});
const verifyRole = 'arn:aws:iam::502761806921:role/cdkpf-monthly-verify';
const checkoutStep: github.workflows.JobStep = {
  uses: 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
};
const awsCredsStep: github.workflows.JobStep = {
  name: 'Configure AWS credentials',
  // OIDC で検証ロールを受け取る action なので、ほかの action と同じく SHA で固定する（v6.3.0）
  uses: 'aws-actions/configure-aws-credentials@e1253824e5c10ff9df46874f81ed3ec929e19cfd',
  with: {
    'role-to-assume': verifyRole,
    'aws-region': 'ap-northeast-1',
    'role-duration-seconds': 14400,
  },
};
// ジョブレベル if では matrix コンテキストが使えないため、
// 単一サービス dispatch の絞り込みは matrix 自体を plan ジョブで組んで実現する
monthlyVerify.addJob('plan', {
  runsOn: ['ubuntu-latest'],
  // rules/ を読むために checkout する（行列は実行時に組む）
  permissions: { contents: github.workflows.JobPermission.READ },
  outputs: { services: { stepId: 'plan', outputName: 'services' } },
  steps: [
    checkoutStep,
    {
      id: 'plan',
      name: 'Compute service matrix',
      // 入力は env 経由で渡す。run の中に ${{ }} で展開すると、値がそのままシェルのコードになる
      env: { SERVICE: '${{ inputs.service }}', RULES: '${{ inputs.rules }}' },
      run: 'python3 scripts/plan-services.py "$SERVICE" "$RULES" >> "$GITHUB_OUTPUT"',
    },
  ],
});
// フィクスチャが前提にする常設物（bench/fixtures.sh）を、シャードより先に 1 回だけそろえる。落ちても verify は
// 止めない: 常設物を指すルールが repro.expect と合わない理由で倒れて INCONCLUSIVE になるだけ
monthlyVerify.addJob('fixtures', {
  runsOn: ['ubuntu-latest'],
  permissions: {
    idToken: github.workflows.JobPermission.WRITE,
    contents: github.workflows.JobPermission.READ,
  },
  steps: [
    checkoutStep,
    awsCredsStep,
    { name: 'Provision fixtures', run: 'bash bench/fixtures.sh', continueOnError: true },
    // 検証を始める前に、アカウントに今あるものを控える。report ジョブがこれと比べて、検証のあいだに現れたものを
    // 種類を問わず見つける。控えられなくても検証は止めない: 控えが無いことを report 側が残りとして知らせる
    { name: 'Snapshot what exists', run: 'mkdir -p bench/out && python3 bench/leftovers.py snapshot --out bench/out/baseline.json', continueOnError: true },
    {
      name: 'Upload snapshot',
      continueOnError: true,
      uses: 'actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a',
      with: { name: 'baseline', path: 'bench/out/baseline.json' },
    },
  ],
});
monthlyVerify.addJob('verify', {
  runsOn: ['ubuntu-latest'],
  needs: ['plan', 'fixtures'],
  timeoutMinutes: 300,
  permissions: {
    idToken: github.workflows.JobPermission.WRITE,
    contents: github.workflows.JobPermission.READ,
  },
  strategy: {
    failFast: false,
    maxParallel: 4, // VPC クォータ 5 に対し shard 内逐次 × 並列 4 で同時 VPC を上限未満に抑える
    matrix: {
      domain: { service: '${{ fromJSON(needs.plan.outputs.services) }}' as unknown as string[] },
    },
  },
  steps: [
    checkoutStep,
    awsCredsStep,
    {
      name: 'Verify rules',
      // シャードは並列なので 1 本ずつの照合はしない（report ジョブが全部終わってから 1 度だけ見る）
      env: { SERVICE: '${{ matrix.service }}', CDKPF_RULES: '${{ inputs.rules }}', CDKPF_GUARD: '0' },
      run: 'bash bench/verify-all.sh "$SERVICE"',
    },
    {
      name: 'Upload results',
      if: 'always()',
      uses: 'actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a',
      with: { name: 'verify-${{ matrix.service }}', path: 'bench/out/\nbench/logs/' },
    },
  ],
});
monthlyVerify.addJob('report', {
  runsOn: ['ubuntu-latest'],
  needs: ['plan', 'verify'],
  if: 'always()',
  permissions: {
    idToken: github.workflows.JobPermission.WRITE,
    contents: github.workflows.JobPermission.READ,
    issues: github.workflows.JobPermission.WRITE,
  },
  env: { GH_TOKEN: '${{ github.token }}' },
  // 既定の bash -e には pipefail が無く、`| tee` の左が落ちても step は緑になる（Redundancy scan が
  // コンパイルに失敗したまま緑だった）
  defaults: { run: { shell: 'bash' } },
  steps: [
    checkoutStep,
    awsCredsStep,
    {
      name: 'Download results',
      uses: 'actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c',
      // verify は bench/out/ と bench/logs/ を上げるので artifact の根は bench/。bench/out/ に落とすと
      // bench/out/out/*.jsonl になり、report.sh が 1 行も読めず「all green」と言い続けていた（#51 から）
      with: { 'pattern': 'verify-*', 'path': 'bench/', 'merge-multiple': true },
    },
    {
      name: 'Download snapshot',
      continueOnError: true,
      uses: 'actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c',
      with: { name: 'baseline', path: 'bench/out/' },
    },
    { name: 'Sweep leftover stacks', run: 'bash bench/sweep.sh | tee bench/out/sweep.log' },
    // スタックの外に残ったもの。LEFTOVER 行は sweep.log に足して issue に載せ、赤くするのは最後の step
    {
      name: 'Check for leftovers',
      if: '!cancelled()',
      run: 'python3 bench/leftovers.py check --baseline bench/out/baseline.json --delete | tee -a bench/out/sweep.log || true',
    },
    {
      name: 'Setup node',
      uses: 'actions/setup-node@820762786026740c76f36085b0efc47a31fe5020',
      with: { 'node-version': '26' }, // workflowNodeVersion と揃える。20 のままだと node>=22 を要求する依存（stream-chain 4.x）で Install が落ちる
    },
    // monthly-verify も projen 管理外のカスタムワークフローなので Setup pnpm を自分で入れる。
    {
      name: 'Setup pnpm',
      uses: 'pnpm/action-setup@v4',
      with: { version: '10.33.0' },
    },
    { name: 'Install', run: 'pnpm install --frozen-lockfile' },
    // 不要化スキャン: 実機ではなく同梱エンジンに fail テンプレートを掛け直し、
    // 組み込みが止めるようになったルール（＝退役候補）を洗い出す
    { name: 'Redundancy scan', run: 'npx projen redundancy-scan | tee bench/out/redundancy.log' },
    // 手前が落ちても BROKEN / INCONCLUSIVE / LEFTOVER は起票する
    // 計画した service を渡し、結果の行が無いルールを INCONCLUSIVE として数えさせる。シャードが
    // 認証や打ち切りで落ちると jsonl ごと無くなり、残りのシャードだけで「all green」と言っていた
    {
      name: 'Report',
      if: '!cancelled()',
      env: { CDKPF_PLAN: '${{ needs.plan.outputs.services }}', CDKPF_RULES: '${{ inputs.rules }}' },
      run: 'bash bench/report.sh',
    },
    // 締めの行（check:）が無いのは、照合が途中で落ちたということ。それも赤にする
    {
      name: 'Fail on leftovers',
      if: '!cancelled()',
      run: 'if grep "^LEFTOVER" bench/out/sweep.log || ! grep -q "^check:" bench/out/sweep.log; then exit 1; fi',
    },
  ],
});

// 毎日の残り物の確認。月次の最後の照合だけだと、手元の測定が残したものと、途中で打ち切られた月次のスタックが
// 次の月まで課金され続ける。月次が動いているあいだは触らない（月次の report ジョブが自分で片付ける）
const leftoverCheck = new github.GithubWorkflow(project.github!, 'leftover-check', {
  limitConcurrency: true,
  concurrencyOptions: { group: 'leftover-check', cancelInProgress: false },
});
leftoverCheck.on({
  schedule: [{ cron: '0 21 * * *' }], // 毎日 21:00 UTC = JST 6:00
  workflowDispatch: {},
});
const monthlyIdle = "steps.monthly.outputs.running == '0'";
leftoverCheck.addJob('check', {
  runsOn: ['ubuntu-latest'],
  timeoutMinutes: 120,
  permissions: {
    idToken: github.workflows.JobPermission.WRITE,
    contents: github.workflows.JobPermission.READ,
    actions: github.workflows.JobPermission.READ,
    issues: github.workflows.JobPermission.WRITE,
  },
  env: { GH_TOKEN: '${{ github.token }}' },
  defaults: { run: { shell: 'bash' } },
  steps: [
    checkoutStep,
    {
      id: 'monthly',
      name: 'Is the monthly run working',
      run: [
        'n=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/monthly-verify.yml/runs?per_page=30" --jq \'[.workflow_runs[] | select(.status != "completed")] | length\')',
        'echo "running=$n" | tee -a "$GITHUB_OUTPUT"',
      ].join('\n'),
    },
    { ...awsCredsStep, if: monthlyIdle },
    // 手元で測っている途中のスタックに当たらないよう、4 時間たったものだけを消す（作業中のものは状態で外れる）
    {
      name: 'Sweep leftover stacks',
      if: monthlyIdle,
      env: { SWEEP_MIN_AGE: '14400' },
      run: 'mkdir -p bench/out && bash bench/sweep.sh | tee bench/out/sweep.log',
    },
    {
      name: 'Check for leftovers',
      if: monthlyIdle,
      run: 'python3 bench/leftovers.py check --delete | tee -a bench/out/sweep.log || true',
    },
    { name: 'Report', if: monthlyIdle, run: 'bash bench/leftover-issue.sh bench/out/sweep.log' },
  ],
});

// ルール間チェックの月次実行。候補生成（Z3 なし）でサービス別ペア数を数え、
// ペア数で均等化したグループを plan ジョブが実行時に組む（monthly-verify の
// plan と同じ理由: サービス一覧をここに焼くと、サービスを足す PR が毎回
// その行で衝突する）。最大グループは約190ペアで、判定が約3秒/ペアなので
// 1 ジョブ約11分が見積もり。AWS は不要。候補は scripts/crossrule-baseline.txt
// と突き合わせて既知/新規/消滅に分類し、新規（COVER・強を含む）がジョブサマリで
// 目立つようにする。報告のみでジョブは落とさない。
const monthlyCrossrule = new github.GithubWorkflow(project.github!, 'monthly-crossrule', {
  limitConcurrency: true,
  concurrencyOptions: { group: 'monthly-crossrule', cancelInProgress: false },
});
monthlyCrossrule.on({
  schedule: [{ cron: '0 18 8 * *' }], // 毎月8日 18:00 UTC（monthly-verify の1日と分散）
  workflowDispatch: {},
});
const crossruleSetupSteps: github.workflows.Step[] = [
  checkoutStep,
  {
    name: 'Setup node',
    uses: 'actions/setup-node@820762786026740c76f36085b0efc47a31fe5020',
    with: { 'node-version': '26' }, // workflowNodeVersion と揃える
  },
  // このワークフローも projen 管理外のカスタムワークフローなので Setup pnpm を自分で入れる。
  {
    name: 'Setup pnpm',
    uses: 'pnpm/action-setup@v4',
    with: { version: '10.33.0' },
  },
  { name: 'Install', run: 'pnpm install --frozen-lockfile' },
];
monthlyCrossrule.addJob('plan', {
  runsOn: ['ubuntu-latest'],
  permissions: { contents: github.workflows.JobPermission.READ },
  outputs: { groups: { stepId: 'plan', outputName: 'groups' } },
  steps: [
    ...crossruleSetupSteps,
    {
      id: 'plan',
      name: 'Compute pair-balanced service groups',
      // projen のバナー等が混ざるので groups= の行だけを抜いて GITHUB_OUTPUT に流す
      run: [
        'npx projen crossrule-scan -- --plan 6 > /tmp/crossrule-plan.txt 2>/tmp/crossrule-plan.log',
        'grep \'^groups=\' /tmp/crossrule-plan.txt >> "$GITHUB_OUTPUT"',
      ].join('\n'),
    },
  ],
});
monthlyCrossrule.addJob('scan', {
  runsOn: ['ubuntu-latest'],
  needs: ['plan'],
  timeoutMinutes: 60,
  permissions: { contents: github.workflows.JobPermission.READ },
  strategy: {
    failFast: false,
    matrix: {
      domain: { group: '${{ fromJSON(needs.plan.outputs.groups) }}' as unknown as string[] },
    },
  },
  steps: [
    ...crossruleSetupSteps,
    {
      name: 'Cross-rule scan',
      env: { SERVICES: '${{ matrix.group.services }}' },
      // 要約（既知/新規/消滅と新規候補の内訳）をジョブサマリへ流す
      run: [
        'npx projen crossrule-scan -- $SERVICES',
        'if [ -f bench/out/crossrule-summary.md ]; then cat bench/out/crossrule-summary.md >> "$GITHUB_STEP_SUMMARY"; fi',
      ].join('\n'),
    },
    {
      name: 'Upload results',
      if: 'always()',
      uses: 'actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a',
      with: { name: 'crossrule-${{ matrix.group.name }}', path: 'bench/out/' },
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

project.synth();
