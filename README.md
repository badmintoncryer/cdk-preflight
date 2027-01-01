<p align="center">
  <img src="https://raw.githubusercontent.com/badmintoncryer/cdk-preflight/main/assets/logo.png" alt="cdk-preflight" width="104" height="104">
</p>

<h1 align="center">cdk-preflight</h1>

<p align="center">
  <strong>Catch deploy-time CloudFormation failures at <code>cdk synth</code> time.</strong>
</p>

<p align="center">
  <a href="https://github.com/badmintoncryer/cdk-preflight/actions/workflows/monthly-verify.yml"><img src="https://github.com/badmintoncryer/cdk-preflight/actions/workflows/monthly-verify.yml/badge.svg" alt="monthly real-deploy verification"></a>
  <a href="https://www.npmjs.com/package/cdk-preflight"><img src="https://img.shields.io/npm/v/cdk-preflight.svg" alt="npm version"></a>
  <a href="https://www.npmjs.com/package/cdk-preflight"><img src="https://img.shields.io/npm/dt/cdk-preflight.svg" alt="npm total downloads"></a>
  <a href="docs/rules.md"><img src="https://img.shields.io/badge/rules-4071-blue" alt="4071 bundled rules"></a>
</p>

Some CloudFormation constraints are not expressed in resource provider schemas — they live only in documentation, in service API validation, or across multiple properties. Templates that violate them pass `cdk synth`, pass CloudFormation pre-deployment validation, and then fail minutes into a deployment, burning a rollback cycle.

cdk-preflight is a curated [Rego rule pack](docs/rules.md) for exactly those constraints, evaluated with the CloudFormation validation engine that ships inside `aws-cdk-lib` (>= 2.267.0). By default a violation **fails `cdk synth`** — a template that is known to fail at deploy time never leaves your machine.

The pack aims at **every deploy-time failure, and every post-deploy run that is certain to fail, that no existing CDK mechanism already catches** — nothing narrower. Every bundled rule is backed by a `fail`/`pass` template pair, and the failure has been reproduced against real AWS. The handful of rules that could not be reproduced are marked `doc-only` and report as **warnings**, as does a rule whose remaining false positives cannot be told from the template (a cross-account Lambda layer the owner may have shared): they show up in the validation report but never fail synth. Rules that the built-in validation engine already covers are deliberately **not** duplicated — a test suite enforces this, and a rule the engine catches up with later is skipped on engines that cover it (see [Scope and rule lifecycle](#scope-and-rule-lifecycle)).

> **Requires `aws-cdk-lib` >= 2.267.0** (released 2026-08-27) — the first release that bundles
> the CloudFormation validation engine. On older versions the rules cannot run at all.

## Quick start

```bash
npm i -D cdk-preflight
npx cdkpf init   # inserts Preflight.apply(app) into your CDK app
                         # (`npx cdkpf init` is the same command, shorter)
```

or add one line yourself:

```ts
import { Preflight } from 'cdk-preflight';

const app = new App();
Preflight.apply(app);
```

On violation, `cdk synth` fails with one error per finding, including the construct trace:

```text
ERROR idle_timeout.timeout_seconds is 5000 but must be between 1 and 4000 seconds (cdk-preflight)
   MyStack/Alb/Resource (Alb16C2F182) aws-cdk-lib.aws_elasticloadbalancingv2.CfnLoadBalancer

Synthesis finished with errors
```

## What it catches

Four ordinary-looking snippets. All of them pass `cdk synth` and CloudFormation
pre-deployment validation, and all of them fail minutes into a deployment:

```ts
// 1) pf-iam-inline-policy-size — enumerate buckets, grant each one, blow past 10,240 chars
//    "Maximum policy size of 10240 bytes exceeded for role IngestRole"
//    (via role.addToPolicy the CDK auto-splits into managed policies instead,
//     and you hit the 6,144-char limit as pf-iam-managed-policy-size)
new iam.Policy(this, 'IngestPolicy', {
  roles: [role],
  statements: [new iam.PolicyStatement({
    actions: ['s3:GetObject', 's3:ListBucket'],
    resources: Array.from({ length: 200 },
      (_, i) => `arn:aws:s3:::data-lake-landing-zone-${i}/year=*/month=*/*`),
  })],
});

// 2) pf-lambda-env-size — a config blob in the environment, over the 4KB total
//    "Lambda was unable to configure your environment variables because the
//     environment variables you have provided exceeded the 4KB limit"
new lambda.Function(this, 'Fn', {
  runtime: lambda.Runtime.NODEJS_22_X,
  handler: 'index.handler',
  code: lambda.Code.fromInline('exports.handler = async () => {};'),
  environment: { FEATURE_FLAGS: JSON.stringify(bigFeatureFlagMap) },
});

// 3) pf-sfn-asl-missing-state (+ pf-sfn-asl-unreachable-state) — a typo in a state name
//    "Invalid State Machine Definition: 'MISSING_TRANSITION_TARGET: ...'"
new sfn.StateMachine(this, 'Pipeline', {
  definitionBody: sfn.DefinitionBody.fromString(JSON.stringify({
    StartAt: 'Validate',
    States: {
      Validate: { Type: 'Pass', Next: 'Transform' },
      Trasform: { Type: 'Pass', End: true },   // typo: Transform
    },
  })),
});

// 4) pf-logs-filter-pattern-bracket — a filter pattern opened with '[' and never closed
//    "If a filter pattern starts with '[' it must end with ']'"
new logs.MetricFilter(this, 'ErrorFilter', {
  logGroup,
  metricNamespace: 'Pipeline',
  metricName: 'Errors',
  filterPattern: logs.FilterPattern.literal('[time, level=ERROR, msg'),
});
```

None of these are type errors, so the L2 constructs accept them; none of them are
expressible in a resource schema, so CloudFormation accepts the template. With
`Preflight.apply(app)` in place they fail `cdk synth` instead.

## Observe-only mode

To roll the rules out gradually, start with `enforce: false`: findings then surface as synth **warnings** through the CDK built-in validator, with construct traces and per-finding acknowledgement:

```ts
Preflight.apply(app, { enforce: false });
```

```text
WARNING idle_timeout.timeout_seconds is 5000 but must be between 1 and 4000 seconds (CloudFormation Validate)
   MyStack/Alb (Alb) aws-cdk-lib.aws_elasticloadbalancingv2.CfnLoadBalancer
   Acknowledge with 'CloudFormation-Validate::pf-elbv2-lb-idle-timeout-range'
```

> **Known limitation with stages.** The AWS CDK CLI drops validation findings for stacks nested in a `Stage`
> before printing them, so in observe-only mode those findings appear **only** in `cdk.out/validation-report.json`
> and never on the console. Enforce mode is not affected: cdk-preflight reports such findings itself and fails
> synthesis. This is a CLI-side bug (present since aws-cdk 2.1128.1), not a rule evaluation problem.

> **If the rules cannot run, the build stops.** When the evaluation engine fails on a template (a rule pack that
> does not compile, an engine bug), enforce mode reports it as a violation named `pf-engine-error` and fails
> synthesis for that stack instead of passing green with no rule having run. The other stacks keep their rules.
> `pf-engine-error` is not a bundled rule and cannot be `exclude`d; `enforce: false` unblocks the build if you
> need one. A rule that errors at run time on a template (a bug in that rule, not a problem in the template)
> costs only the rules of its service: they are skipped for that template, every other rule still runs, and
> `pf-engine-error` is reported as a warning naming the skipped service.

| Option | Default | Effect |
|---|---|---|
| `enforce` | `true` | Violations of bundled rules fail synthesis; set to `false` to only warn |
| `strict` | `false` | With `enforce`: also fail on error-class findings (`ERROR`/`FATAL`, e.g. `F3034`) of the built-in validation engine itself, which the CDK currently downgrades to warnings |
| `exclude` | `[]` | Rule ids to disable |
| `includeUpstreamPending` | `true` | Include rules already proposed to the upstream engine but not yet merged |
| `checkQuotas` | `false` | Also check the target account's Service Quotas and current usage (calls AWS at synth time, see below) |
| `quotaCacheTtl` | 5 minutes | How long `checkQuotas` reuses the usage and deployed-stack state it fetched |

To opt out of a single rule everywhere, pass its id in `exclude`. To suppress a
single *finding* on one construct, acknowledge it — this works in both modes (in enforce
mode with aws-cdk-lib 2.271.0 or later), the id prefix just differs (`cdk-preflight::` when
enforcing, `CloudFormation-Validate::` in observe-only, as printed in the warning text):

```ts
cdk.Validations.of(errorFilter).acknowledge({
  id: 'cdk-preflight::pf-logs-filter-pattern-bracket',
  reason: 'log group is written by a legacy producer; pattern is fixed upstream',
});
```

## Service quota check (opt-in)

The rules only read the template, so they never assert a limit an account can raise. `checkQuotas: true` covers that
gap for the quotas a CDK app runs into most: it adds up what every stack in the app (nested stacks included) is about
to create in each account and Region, and compares that against the account's applied quota and current usage.

```ts
Preflight.apply(app, { checkQuotas: true });
```

| Check | Counts | Against |
|---|---|---|
| `pf-quota-vpcs-per-region` | new `AWS::EC2::VPC` | VPCs per Region (`vpc/L-F678F1CE`) |
| `pf-quota-internet-gateways-per-region` | new `AWS::EC2::InternetGateway` | Internet gateways per Region (`vpc/L-A4707A72`) |
| `pf-quota-elastic-ips-per-region` | new `AWS::EC2::EIP` (one per NAT gateway in a default `ec2.Vpc`) | EC2-VPC Elastic IPs (`ec2/L-0263D0A3`) |
| `pf-quota-lambda-unreserved-concurrency` | increase in `ReservedConcurrentExecutions` | Lambda keeps at least 100 concurrent executions unreserved |

- **Only new resources count.** The deployed template of each stack is read with `GetTemplate`; a resource whose
  logical id and type are already deployed is not counted again, so redeploying an unchanged app never trips the
  check. Resources behind a `Condition` and the brief overlap during a replacement are not counted.
- **A finding fails synth** in enforce mode and is a warning with `enforce: false`. Acknowledge one like any other
  finding (`cdk-preflight::pf-quota-...`; `cdk-preflight-quotas::pf-quota-...` with `enforce: false`). The ids also work in `exclude`, including `pf-quota-check-skipped` to silence the skip warning.
- **It needs credentials in the app process.** The CDK CLI does not pass `--profile` on to the app, so set
  `AWS_PROFILE` (or `AWS_*` variables) instead. When the credentials are missing, lack permissions, or belong to a
  different account than the stack's, the check is skipped with a `pf-quota-check-skipped` warning and synth goes on.
- **Permissions:** `servicequotas:GetServiceQuota`, `servicequotas:GetAWSDefaultServiceQuota`, `ec2:DescribeVpcs`,
  `ec2:DescribeInternetGateways`, `ec2:DescribeAddresses`, `lambda:GetAccountSettings`, `cloudformation:GetTemplate`,
  `cloudformation:DescribeStackResource`. All read-only (`ReadOnlyAccess` covers them). The check also calls
  `sts:GetCallerIdentity`, which IAM never denies.
- **Results are cached** in `cdk.out/.cdk-preflight/quota-cache.json`: usage and deployed templates for
  `quotaCacheTtl` (5 minutes), quota values for 24 hours. Delete the file to force a refetch.
- Usage can change between synth and deploy (another team deploying to the same account), so a clean check is not a
  guarantee. The reverse also happens: EC2 does not always enforce the Elastic IP quota when CloudFormation
  creates several addresses in parallel (measured 2026-10-16: with 4 of 5 in use, two parallel `AWS::EC2::EIP` both
  succeeded), so a template the check stops may occasionally deploy. The check follows the quota, not the race.
- **CloudFormation's own quota warning is a different check.** Since June 2026, creating a change set (and
  `cdk validate` with `--online`, below) warns when a stack would exceed a service quota. That warning runs per stack,
  after the template is uploaded, and never stops the deploy. `checkQuotas` adds up every stack of the app that
  targets the same account and Region, and fails `cdk synth` before anything is uploaded. Both can be on.

## Across stacks

Two checks read every stack of the app at once, because a single template cannot show the problem. They report
**warnings** (they have not been reproduced on the bench yet, see [Scope](#scope-and-rule-lifecycle)) and never fail
synth, in either mode:

| Check | Finds | Deploy error it predicts |
|---|---|---|
| `pf-cfn-export-name-conflict` | two stacks that deploy to the same account and Region export the same name (Stages included) | `Export with name X is already exported by stack Y` |
| `pf-cfn-import-value-missing-export` | `Fn::ImportValue` of a name that starts with the name of a stack of the app (`Producer:...`, CDK's naming) that this stack, in the same account and Region, does not export | `No export named X found` |

Imports of names that do not start with a stack name of the app are left alone, since another app may export them.
Acknowledge a finding with `cdk-preflight-exports::<rule-id>`, or turn a check off with `exclude`.

## Custom resources

An `AwsCustomResource` carries its API call as text, so CloudFormation and its validators see nothing wrong with it. The
mistake shows up when the Lambda function makes the call, in the middle of a deployment. cdk-preflight reads the call back
and compares it with the limits that AWS publishes for the API:

```ts
new cr.AwsCustomResource(this, 'Param', {
  policy: cr.AwsCustomResourcePolicy.fromSdkCalls({ resources: ['*'] }),
  onUpdate: {
    service: 'SSM',
    action: 'putParameter',
    parameters: { Name: '/app/config', Type: 'String', Value: 'v', Description: longText },
    physicalResourceId: cr.PhysicalResourceId.of('config'),
  },
});
// pf-api-call-invalid: ssm PutParameter: Description has 1025 characters, and the API takes 0 to 1024
```

| Check | Finds | Effect |
|---|---|---|
| `pf-api-call-invalid` | a parameter that is missing, of another type, or outside the length, range or pattern of the API | fails synth |
| `pf-api-call-suspect` | a service, API, parameter or value that the API does not have, such as `Type: 'string'` for `String`. The SDK drops an unknown parameter without a word | warns, because AWS may have added it since |

Some bundled rules look at things that CloudFormation has no resource for. They read these calls too: `putItem` without the
sort key of a table in the same stack is `pf-dynamodb-item-key-schema`.

- Values that are only known during the deployment (`Ref`, `Fn::GetAtt`) are left alone.
- A call on delete, and one with `ignoreErrorCodesMatching`, only warns.
- Custom resources with a Lambda function of your own are not read: the template does not say what they call.
- With `enforce: false`, the two checks warn as `cdk-preflight-api-calls::<rule-id>`, and the bundled rules do not read calls.

## Calls in Step Functions and EventBridge Scheduler

A state machine and a schedule with a universal target carry AWS calls as text too. The calls that a state machine makes with
`arn:aws:states:::aws-sdk:...` (`CallAwsService`) or with an integration such as `ecs:runTask`, and those of a schedule
(`arn:aws:scheduler:::aws-sdk:...`, the `Universal` target), are compared with the same limits:

```ts
new tasks.CallAwsService(this, 'Stop', {
  service: 'rds',
  action: 'stopDBCluster',
  parameters: { DBClusterIdentifier: 'app' },
  iamResources: ['*'],
});
// pf-api-call-invalid: State "Stop": rds stopDBCluster: has no parameter DBClusterIdentifier; Step Functions writes it DbClusterIdentifier
```

| Check | Finds | Effect |
|---|---|---|
| `pf-api-call-invalid` | a missing parameter, a wrong type, a name in the wrong case, a call that the service cannot make. The deployment fails | fails synth |
| | a value outside the length, range or pattern, or something missing deeper in the input. The deployment succeeds, and the call fails when it runs | warns |
| `pf-api-call-suspect` | a service, API, parameter or value that the API does not have | warns, because AWS may have added it since |

- Definitions from `fromChainable`, `fromString` and `fromFile` are read, with JSONPath and JSONata.
- Values that are only known during the deployment or the run are left alone: `Ref`, `Fn::GetAtt`, `definitionSubstitutions`, names with
  `.$`, `{% %}` and `<aws.scheduler.scheduled-time>`.
- `enforce: false` and `exclude` work as for custom resources.

## With `cdk validate`

The CDK CLI's experimental `cdk validate` (`cdk --unstable=validate validate`) synthesizes the app and runs its
validation plugins without deploying, so cdk-preflight runs there exactly as in `cdk synth`: in enforce mode a finding
fails the command, with `enforce: false` it is a warning (checked with CLI 2.1147.0). `--watch` re-runs it on each
change. `--online` (the default) also submits the templates to CloudFormation's pre-deployment validation, which
needs credentials and adds the server-side checks (resource name conflicts, the quota warning above); `--no-online`
keeps it offline.

```sh
npx cdk --unstable=validate validate --no-online --watch
```

## With a CloudFormation template

Templates written without CDK (JSON or YAML) are checked with `check`. It needs no CDK app and no AWS credentials;
`aws-cdk-lib` only has to be installed next to cdk-preflight:

```sh
npm i -D cdk-preflight aws-cdk-lib constructs
npx cdkpf check template.yaml
```

```text
ERROR idle_timeout.timeout_seconds is 5000 but must be between 1 and 4000 seconds (cdk-preflight)
   template/Template/Alb (Alb) aws-cdk-lib.aws_elasticloadbalancingv2.CfnLoadBalancer
   Acknowledge with 'cdk-preflight::pf-elbv2-lb-idle-timeout-range'
```

Each template is loaded into its own stack with
[`cloudformation-include`](https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.cloudformation_include-readme.html)
and synthesized with `Preflight.apply`, so the rules and the output are the same as in `cdk synth`. Findings name the
template's file (`template`) and logical ID (`Alb`). The exit code is `0` when nothing fails, `1` on findings, and `2`
when a template cannot be read, so the command works as a CI step as it is.

| Flag | What it does |
|---|---|
| `--exclude <id,...>` | Rule ids to skip, as `exclude` |
| `--warn` | Report findings as warnings and exit `0`, as `enforce: false` |
| `--region <r>`, `--account <id>` | The environment the template deploys to. Rules that depend on the Region or account only run when it is given |
| `--output <dir>` | Where to write the synthesized assembly and `validation-report.json`. Default: a temporary directory |

Several templates can be checked at once: `npx cdkpf check network.yaml app.yaml`.
`cfn-idle-cost` and `cfn-exec-policy` read template files directly as well.

## Bundled rules

See [docs/rules.md](docs/rules.md) for the generated rule table.

<!-- supported-resources:start -->
<details>
<summary><b>540 resource types across 116 services</b> — click to expand</summary>

Resource names are relative to `AWS::<Service>::`; the number in parentheses is how many rules target that type.

| Service | Resource types |
|---|---|
| **(any resource type)** | `*` (14) |
| **AmazonMQ** | `Broker` (1) |
| **ApiGateway** | `ApiKey` (1), `Authorizer` (7), `Deployment` (3), `DocumentationPart` (1), `DomainName` (4), `GatewayResponse` (1), `Method` (16), `Model` (3), `Resource` (2), `RestApi` (6), `Stage` (9), `UsagePlan` (5), `VpcLink` (1) |
| **ApiGatewayV2** | `Api` (10), `Authorizer` (11), `DomainName` (3), `Integration` (19), `IntegrationResponse` (1), `Model` (2), `Route` (8), `RouteResponse` (2), `Stage` (9), `VpcLink` (1) |
| **ApplicationAutoScaling** | `ScalableTarget` (23), `ScalingPolicy` (31) |
| **ApplicationSignals** | `ServiceLevelObjective` (1) |
| **AppStream** | `Stack` (1) |
| **AppSync** | `Api` (8), `ApiCache` (4), `ApiKey` (2), `ChannelNamespace` (5), `DataSource` (17), `DomainName` (1), `FunctionConfiguration` (25), `GraphQLApi` (19), `GraphQLSchema` (12), `Resolver` (34), `SourceApiAssociation` (3) |
| **APS** | `AnomalyDetector` (9), `ResourcePolicy` (5), `RuleGroupsNamespace` (10), `Workspace` (13) |
| **Athena** | `DataCatalog` (8), `WorkGroup` (11) |
| **AutoScaling** | `AutoScalingGroup` (46), `LifecycleHook` (8), `ScalingPolicy` (43), `ScheduledAction` (13), `WarmPool` (4) |
| **AutoScalingPlans** | `ScalingPlan` (2) |
| **Backup** | `BackupPlan` (13), `BackupSelection` (6), `BackupVault` (5), `Framework` (3), `LogicallyAirGappedBackupVault` (2), `ReportPlan` (3), `RestoreTestingPlan` (7), `RestoreTestingSelection` (4) |
| **Batch** | `ComputeEnvironment` (42), `ConsumableResource` (3), `JobDefinition` (113), `JobQueue` (19), `SchedulingPolicy` (10), `ServiceEnvironment` (7) |
| **BCM** | `ScheduledReport` (1) |
| **Bedrock** | `ApplicationInferenceProfile` (2), `AutomatedReasoningPolicy` (3), `Blueprint` (3), `DataAutomationProject` (8), `DataSource` (12), `Flow` (14), `Guardrail` (19), `IntelligentPromptRouter` (5), `KnowledgeBase` (18), `Prompt` (5) |
| **BedrockAgentCore** | `ApiKeyCredentialProvider` (1), `BrowserCustom` (2), `BrowserProfile` (1), `CapacityProvider` (8), `CodeInterpreterCustom` (2), `ConfigurationBundle` (3), `Dataset` (2), `Evaluator` (4), `Gateway` (16), `GatewayRateLimit` (5), `GatewayRule` (5), `GatewayTarget` (12), `Harness` (3), `HarnessEndpoint` (2), `Memory` (14), `OAuth2CredentialProvider` (5), `OnlineEvaluationConfig` (3), `PaymentCredentialProvider` (1), `PaymentManager` (1), `Policy` (3), `ResourcePolicy` (1), `Runtime` (16), `RuntimeEndpoint` (1) |
| **Budgets** | `Budget` (30) |
| **Cassandra** | `Keyspace` (3), `Table` (21), `Type` (12) |
| **CE** | `AnomalyMonitor` (1), `AnomalySubscription` (1) |
| **CertificateManager** | `Certificate` (10) |
| **Chime** | `Channel` (3) |
| **CleanRooms** | `ConfiguredTable` (2) |
| **CloudFormation** | `GuardHook` (1), `Stack` (2), `StackSet` (6) |
| **CloudFront** | `AnycastIpList` (1), `CachePolicy` (7), `ContinuousDeploymentPolicy` (5), `Distribution` (60), `Function` (5), `KeyGroup` (1), `KeyValueStore` (2), `OriginRequestPolicy` (5), `PublicKey` (1), `RealtimeLogConfig` (3), `ResponseHeadersPolicy` (8), `VpcOrigin` (2) |
| **CloudTrail** | `EventDataStore` (1), `Trail` (29) |
| **CloudWatch** | `Alarm` (36), `Alert` (5), `AnomalyDetector` (10), `CompositeAlarm` (8), `Dashboard` (17), `InsightRule` (11), `LogAlarm` (4), `MetricStream` (9), `Space` (3) |
| **CodeBuild** | `Fleet` (1), `Project` (40), `ReportGroup` (2), `SourceCredential` (5) |
| **CodeCommit** | `Repository` (12) |
| **CodeConnections** | `Connection` (1) |
| **CodeDeploy** | `Application` (9), `DeploymentConfig` (18), `DeploymentGroup` (29) |
| **CodePipeline** | `CustomActionType` (4), `Pipeline` (31), `Webhook` (3) |
| **CodeStarNotifications** | `NotificationRule` (15) |
| **Cognito** | `IdentityPool` (4), `IdentityPoolRoleAttachment` (7), `LogDeliveryConfiguration` (3), `ManagedLoginBranding` (2), `UserPool` (59), `UserPoolClient` (24), `UserPoolDomain` (7), `UserPoolGroup` (1), `UserPoolIdentityProvider` (11), `UserPoolResourceServer` (5), `UserPoolRiskConfigurationAttachment` (6), `UserPoolUICustomizationAttachment` (2) |
| **Config** | `ConfigRule` (11), `ConfigurationAggregator` (4), `ConfigurationRecorder` (8), `ConformancePack` (4), `DeliveryChannel` (1), `RemediationConfiguration` (5) |
| **DataSync** | `LocationObjectStorage` (1), `LocationSMB` (1), `Task` (1) |
| **DAX** | `Cluster` (1), `ParameterGroup` (1), `SubnetGroup` (1) |
| **Deadline** | `Fleet` (1) |
| **DirectoryService** | `MicrosoftAD` (12) |
| **DMS** | `DataProvider` (1), `Endpoint` (7), `EventSubscription` (1), `InstanceProfile` (1), `ReplicationSubnetGroup` (3) |
| **DocDB** | `DBCluster` (21), `DBClusterParameterGroup` (1), `DBInstance` (1), `DBSubnetGroup` (4), `EventSubscription` (1) |
| **DocDBElastic** | `Cluster` (18) |
| **DynamoDB** | `GlobalTable` (26), `Table` (39) |
| **EC2** | `ApplicationStatusCheck` (1), `ClientVpnAuthorizationRule` (1), `ClientVpnEndpoint` (7), `CustomerGateway` (1), `DHCPOptions` (3), `EC2Fleet` (3), `EIPAssociation` (1), `FlowLog` (4), `Host` (1), `Instance` (10), `InstanceEventWindow` (2), `KeyPair` (1), `LaunchTemplate` (14), `NatGateway` (2), `NetworkAclEntry` (2), `NetworkInterface` (4), `PlacementGroup` (5), `PrefixList` (4), `Route` (1), `RouteServer` (1), `SecondaryNetwork` (1), `SecurityGroup` (14), `SecurityGroupEgress` (8), `SecurityGroupIngress` (8), `SpotFleet` (3), `Subnet` (18), `SubnetCidrReservation` (1), `TrafficMirrorTarget` (1), `TransitGateway` (2), `TransitGatewayRoute` (1), `Volume` (6), `VPC` (3), `VPCCidrBlock` (2), `VPCEndpoint` (4), `VPCGatewayAttachment` (1), `VPNConnection` (5) |
| **ECR** | `PullThroughCacheRule` (3), `RegistryScanningConfiguration` (1), `ReplicationConfiguration` (1), `Repository` (10), `RepositoryCreationTemplate` (11), `SigningConfiguration` (1) |
| **ECS** | `CapacityProvider` (3), `Cluster` (6), `Service` (41), `TaskDefinition` (76), `TaskSet` (2) |
| **EFS** | `AccessPoint` (1), `FileSystem` (8), `MountTarget` (4) |
| **EKS** | `AccessEntry` (15), `Addon` (5), `Cluster` (28), `FargateProfile` (5), `IdentityProviderConfig` (3), `Nodegroup` (21), `PodIdentityAssociation` (5) |
| **ElastiCache** | `CacheCluster` (10), `GlobalReplicationGroup` (1), `ParameterGroup` (1), `ReplicationGroup` (16), `ServerlessCache` (3), `SubnetGroup` (1), `User` (6), `UserGroup` (2) |
| **ElasticBeanstalk** | `Application` (3), `ConfigurationTemplate` (38), `Environment` (36) |
| **ElasticLoadBalancingV2** | `Listener` (57), `ListenerCertificate` (2), `ListenerRule` (39), `LoadBalancer` (37), `TargetGroup` (63), `TrustStore` (1), `TrustStoreRevocation` (1) |
| **Events** | `ApiDestination` (1), `Archive` (5), `Connection` (1), `Endpoint` (2), `EventBus` (4), `Rule` (34) |
| **EventSchemas** | `Discoverer` (3), `Registry` (4), `RegistryPolicy` (1), `Schema` (5) |
| **EventsV2** | `Subscriber` (5) |
| **FIS** | `ExperimentTemplate` (1) |
| **FSx** | `FileSystem` (2) |
| **GameLift** | `ContainerFleet` (1), `GameSessionQueue` (1) |
| **GlobalAccelerator** | `Accelerator` (1), `EndpointGroup` (10), `Listener` (3) |
| **Glue** | `Classifier` (6), `Connection` (5), `Crawler` (10), `CustomEntityType` (1), `Database` (1), `DataQualityRuleset` (1), `Job` (19), `MLTransform` (4), `Partition` (1), `Schema` (3), `SecurityConfiguration` (1), `Session` (1), `Table` (3), `Trigger` (15), `UserDefinedFunction` (2), `Workflow` (1) |
| **Grafana** | `Workspace` (8) |
| **GreengrassV2** | `ComponentVersion` (1) |
| **IAM** | `Group` (28), `GroupPolicy` (23), `InstanceProfile` (3), `ManagedPolicy` (33), `OIDCProvider` (2), `Policy` (34), `Role` (52), `RolePolicy` (23), `ServiceLinkedRole` (1), `User` (29), `UserPolicy` (23) |
| **ImageBuilder** | `ContainerRecipe` (1), `Image` (2), `ImagePipeline` (2), `InfrastructureConfiguration` (1), `Workflow` (1) |
| **IoT** | `Authorizer` (3), `Certificate` (1), `CertificateProvider` (2), `Command` (2), `DomainConfiguration` (3), `Job` (2), `JobTemplate` (4), `MitigationAction` (2), `Policy` (5), `PolicyPrincipalAttachment` (1), `ProvisioningTemplate` (3), `RoleAlias` (1), `ScheduledAudit` (3), `Thing` (1), `ThingGroup` (2), `TopicRule` (6), `TopicRuleDestination` (2) |
| **IoTSiteWise** | `AssetModel` (1) |
| **IVS** | `Channel` (1), `RecordingConfiguration` (2) |
| **Kendra** | `DataSource` (1) |
| **Kinesis** | `Channel` (3), `ResourcePolicy` (5), `Stream` (12), `StreamConsumer` (3) |
| **KinesisAnalyticsV2** | `Application` (24), `ApplicationCloudWatchLoggingOption` (1), `ApplicationOutput` (1), `ApplicationReferenceDataSource` (1) |
| **KinesisFirehose** | `DeliveryStream` (73) |
| **KMS** | `Alias` (2), `Key` (13), `ReplicaKey` (4) |
| **LakeFormation** | `DataCellsFilter` (1) |
| **Lambda** | `Alias` (9), `CodeSigningConfig` (1), `EventInvokeConfig` (5), `EventSourceMapping` (58), `Function` (65), `LayerVersion` (6), `LayerVersionPermission` (3), `NetworkConnector` (2), `Permission` (18), `Url` (9), `Version` (3), `WebFunctionEndpoint` (2) |
| **Location** | `APIKey` (1) |
| **Logs** | `AccountPolicy` (6), `DeliveryDestination` (3), `Destination` (1), `LogAnomalyDetector` (2), `LogGroup` (15), `MetricFilter` (11), `QueryDefinition` (1), `ResourcePolicy` (1), `SubscriptionFilter` (8), `Transformer` (4) |
| **MediaConnect** | `Flow` (11), `FlowMediaStream` (11) |
| **MediaConvert** | `JobTemplate` (13), `Preset` (32), `Queue` (3) |
| **MediaPackageV2** | `Channel` (1) |
| **MediaTailor** | `Channel` (13), `Function` (6), `PlaybackConfiguration` (13), `SourceLocation` (5), `VodSource` (5) |
| **MemoryDB** | `ACL` (2), `Cluster` (12), `MultiRegionCluster` (1), `ParameterGroup` (2), `SubnetGroup` (2), `User` (5) |
| **MSK** | `BatchScramSecret` (2), `Cluster` (31), `ClusterPolicy` (1), `Configuration` (4), `Replicator` (10), `ServerlessCluster` (4) |
| **Neptune** | `DBCluster` (11), `DBClusterParameterGroup` (3), `DBInstance` (3), `DBParameterGroup` (2), `DBSubnetGroup` (3), `GlobalCluster` (2) |
| **NeptuneGraph** | `Graph` (3), `PrivateGraphEndpoint` (1) |
| **NetworkFirewall** | `ContainerAssociation` (1), `FirewallPolicy` (20), `RuleGroup` (37), `TLSInspectionConfiguration` (7) |
| **OpenSearchServerless** | `AccessPolicy` (8), `Collection` (2), `CollectionGroup` (3), `LifecyclePolicy` (6), `SecurityConfig` (5), `SecurityPolicy` (15) |
| **OpenSearchService** | `Domain` (69) |
| **Pipes** | `Pipe` (11) |
| **RDS** | `DBCluster` (23), `DBClusterParameterGroup` (1), `DBInstance` (40), `DBParameterGroup` (2), `DBProxy` (4), `DBProxyTargetGroup` (2), `DBShardGroup` (1), `DBSubnetGroup` (3), `EventSubscription` (4), `GlobalCluster` (1), `OptionGroup` (2) |
| **Redshift** | `Cluster` (25), `ClusterParameterGroup` (1), `ClusterSubnetGroup` (1), `EventSubscription` (2), `ScheduledAction` (3), `Snapshot` (1), `SnapshotSchedule` (1), `UsageLimit` (2) |
| **RedshiftServerless** | `Namespace` (5), `Workgroup` (6) |
| **ResourceGroups** | `Group` (2) |
| **RolesAnywhere** | `TrustAnchor` (1) |
| **Route53** | `CidrCollection` (11), `DNSSEC` (3), `HealthCheck` (32), `HostedZone` (15), `KeySigningKey` (9), `QueryLoggingConfig` (3), `RecordSet` (77), `RecordSetGroup` (80) |
| **Route53Profiles** | `ProfileAssociation` (4), `ProfileResourceAssociation` (8) |
| **Route53Resolver** | `FirewallDomainList` (3), `FirewallRuleGroup` (18), `FirewallRuleGroupAssociation` (4), `ResolverDNSSECConfig` (1), `ResolverEndpoint` (19), `ResolverQueryLoggingConfig` (2), `ResolverQueryLoggingConfigAssociation` (2), `ResolverRule` (17), `ResolverRuleAssociation` (1) |
| **S3** | `AccessPoint` (1), `Bucket` (74), `BucketPolicy` (4), `StorageLens` (5), `StorageLensGroup` (3) |
| **S3Express** | `AccessPoint` (3), `DirectoryBucket` (12) |
| **S3Vectors** | `Index` (1), `VectorBucket` (1) |
| **SageMaker** | `Cluster` (1), `EndpointConfig` (1) |
| **Scheduler** | `Schedule` (12), `ScheduleGroup` (1) |
| **SecretsManager** | `ResourcePolicy` (2), `RotationSchedule` (5), `Secret` (5), `SecretTargetAttachment` (1) |
| **ServiceDiscovery** | `HttpNamespace` (3), `Instance` (20), `PrivateDnsNamespace` (7), `PublicDnsNamespace` (5), `Service` (14) |
| **SES** | `ConfigurationSet` (1), `ConfigurationSetEventDestination` (10), `ContactList` (1), `EmailIdentity` (6), `ReceiptRule` (14), `ReceiptRuleSet` (2), `Template` (1) |
| **SNS** | `Subscription` (15), `Topic` (34), `TopicInlinePolicy` (1), `TopicPolicy` (4) |
| **SQS** | `Queue` (21), `QueueInlinePolicy` (1), `QueuePolicy` (2) |
| **SSM** | `Association` (4), `DefaultHostManagementConfiguration` (2), `Document` (5), `MaintenanceWindow` (2), `MaintenanceWindowTarget` (1), `MaintenanceWindowTask` (1), `Parameter` (7), `ResourceDataSync` (1) |
| **StepFunctions** | `Activity` (4), `StateMachine` (31) |
| **StorageGateway** | `Tape` (3) |
| **Synthetics** | `Canary` (21) |
| **Timestream** | `Table` (1) |
| **Transcribe** | `CallAnalyticsCategory` (4), `MedicalVocabulary` (3), `Vocabulary` (5), `VocabularyFilter` (3) |
| **Transfer** | `Connector` (3), `Server` (12), `Workflow` (4) |
| **VerifiedPermissions** | `IdentitySource` (3), `Policy` (31), `PolicyStore` (27), `PolicyStoreAlias` (1), `PolicyTemplate` (34) |
| **VpcLattice** | `AccessLogSubscription` (3), `AuthPolicy` (3), `DomainVerification` (1), `Listener` (13), `ResourceConfiguration` (30), `ResourceGateway` (6), `ResourcePolicy` (1), `Rule` (8), `Service` (2), `ServiceNetwork` (1), `ServiceNetworkResourceAssociation` (3), `ServiceNetworkServiceAssociation` (3), `ServiceNetworkVpcAssociation` (8), `TargetGroup` (16) |
| **WAFv2** | `IPSet` (5), `LoggingConfiguration` (3), `RegexPatternSet` (5), `RuleGroup` (21), `WebACL` (26), `WebACLAssociation` (2) |
| **XRay** | `Group` (4), `ResourcePolicy` (3), `SamplingRule` (10) |

</details>
<!-- supported-resources:end -->

Highlights:

- **ELBv2**: `idle_timeout` / `deregistration_delay` / `slow_start` attribute ranges (stringly-typed Key/Value attributes are invisible to schema validation)
- **IAM**: managed (6,144 chars) and inline (role/group/user) policy document size limits
- **CloudFront**: `MinTTL <= DefaultTTL <= MaxTTL` ordering, ACM certificates must live in `us-east-1`
- **Step Functions**: `Next`/`Default`/`Choices` must reference defined states (a dangling `StartAt` is already caught by the engine's built-in `E3601`)
- **EC2**: security group TCP/UDP port ranges and `FromPort <= ToPort`

## Pull request report (GitHub Action)

The repository is also a GitHub Action that synthesizes the app on both sides of a pull request and posts **one comment** with:

- the cdk-preflight findings of the pull request, `enforce: false` warnings included (from `cdk.out/validation-report.json`, or the synth log),
- the idle cost change, from [cfn-idle-cost](https://github.com/badmintoncryer/cfn-idle-cost) (what the stacks cost a month with zero traffic),
- the CloudFormation execution role permission change, from [cfn-exec-policy](https://github.com/badmintoncryer/cfn-exec-policy).

```yaml
name: cdk-report
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with: { node-version: 22 }
      - uses: badmintoncryer/cdk-preflight@main # pin a commit SHA to keep the report from changing under you
        with:
          idle-cost-args: --region us-east-1 --max-increase 50
          exec-policy-args: --fail-on wildcard,unknown
```

The base branch is fetched and synthesized in a separate worktree, so neither side needs AWS credentials (unless the app's synth does lookups that are not in `cdk.context.json`). The comment is updated on each push and also written to the job summary. The job fails when the pull request has cdk-preflight errors, does not synthesize, or goes over a budget or `--fail-on` given to the other two tools; the `failed` output says which.

| Input | What it does |
|---|---|
| `working-directory` | Directory of the CDK app (where `cdk.json` is). Default `.` |
| `install` | Install command, run on both sides. Default `npm ci`; empty to skip |
| `synth` | Synth command, run on both sides. It must write `cdk.out` in the app directory. Default `npx cdk synth -q` |
| `base-ref` | Branch to compare against. Default: the pull request's base branch |
| `idle-cost`, `idle-cost-args`, `idle-cost-version` | `false` to leave the idle cost out; more `cfn-idle-cost` flags (`--region` is needed for env-agnostic stacks); the `cfn-idle-cost` version to run (pinned by default) |
| `exec-policy`, `exec-policy-args`, `exec-policy-version` | `false` to leave the permissions out; more `cfn-exec-policy diff` flags; the `cfn-exec-policy` version to run (pinned by default) |
| `comment` | `false` to only write the job summary. Default `true` |
| `github-token` | Token used to comment. Default `github.token` |

When the base branch does not synthesize, the idle cost is shown for the whole app instead of the change, and the permission change is left out.

## For AI agents

To add cdk-preflight to a CDK app:

1. `npm i -D cdk-preflight`
2. `npx cdk-preflight init` — or the shorter alias `npx cdkpf init` (finds the entry point via `cdk.json` and inserts `Preflight.apply(app)`; use `--dry-run` to preview)
3. Run `cdk synth`. Violations fail the synth with a validation report; each finding carries a rule id, the actual value, and a suggested fix
4. To fix a finding, prefer correcting the resource. To opt out instead: `exclude: ['<rule-id>']` disables one rule, `enforce: false` switches to warn-only reporting

The machine-readable findings are written to `cdk.out/validation-report.json` when synthesizing with `-c @aws-cdk/core:validationReportJson=true`.

For a CloudFormation template written without CDK, run `npx cdkpf check <template...>` instead (exit `1` on findings; `--output <dir>` keeps `validation-report.json`).

The two sibling tools also run as MCP servers, so an agent can check the same `cdk.out` for what it costs idle and
what it asks of the CloudFormation execution role:

```sh
claude mcp add idle-cost -- npx -y cfn-idle-cost mcp       # idle_cost
claude mcp add exec-policy -- npx -y cfn-exec-policy mcp   # exec_policy_explain / _generate / _diff / _doctor
```

### Report missed deploy errors

cdk-preflight only knows the failure modes it has benched. When a deploy fails on a constraint the pack should have caught, that report is how new rules get added — but at that moment cdk-preflight is out of the loop (it passed the synth), so the instruction has to already sit in your agent's context. Paste this into your repository's `AGENTS.md` (or `CLAUDE.md`):

```markdown
## cdk-preflight: report missed deploy errors

If `cdk deploy` fails even though `cdk synth` (with cdk-preflight enabled) passed,
and the failure is a service-side validation rejection — CREATE_FAILED/UPDATE_FAILED
with a 400-class message such as "Invalid request provided: ..." — cdk-preflight is
missing a rule. Report it:

1. Qualify first. NOT reportable: AccessDenied / permissions, service quotas
   (those belong to the opt-in `checkQuotas`; open a regular issue if it missed one),
   throttling, name conflicts with existing resources, stabilization timeouts.
2. Redact account-specific data (account IDs -> 123456789012, real ARNs/domains
   -> placeholders).
3. Search existing issues: https://github.com/badmintoncryer/aws-preflight-rules/issues
4. With your user's approval, open a "Missed deploy error" issue there with the verbatim
   error message, the resource type, a minimal template snippet, and your
   aws-cdk-lib / cdk-preflight versions.
```

### Report false positives

A finding on a template that deploys is a bug in the rule. `exclude` or an acknowledgement unblocks your build, but only a report fixes it for everyone: each fixed report is kept as a regression fixture, so the same shape cannot come back. Paste this into your repository's `AGENTS.md` (or `CLAUDE.md`) next to the section above:

```markdown
## cdk-preflight: report false positives

If cdk-preflight reports a finding on a resource that deploys fine — the same
template (or the same resource with the same property values) reached
CREATE_COMPLETE / UPDATE_COMPLETE, or is already running — the rule is wrong.
Unblock the build with an acknowledgement or `exclude`, then report it:

1. Reduce it to the smallest synthesized template (`Resources` only) on which
   the rule still fires; run `npx cdkpf check <template> --region <deploy Region>`
   to confirm.
2. Redact account-specific data (account IDs -> 123456789012, real ARNs/domains
   -> placeholders).
3. Search existing issues: https://github.com/badmintoncryer/aws-preflight-rules/issues
4. With your user's approval, open a "False positive" issue there with the rule id,
   the finding text, the minimal template, how you know it deploys, the deploy
   Region, and your aws-cdk-lib / cdk-preflight versions.
```

## Scope and rule lifecycle

A constraint belongs in the pack when violating it makes a real deployment fail, or lets the deployment succeed and then makes every run of the deployed resource fail (an SSM Automation association that targets several tags, for example), *and* no layer that sees the same synthesized template already blocks it. There is no further "is this worth a rule" question — if the gap is real, it gets a rule.

CDK L2 construct validation is deliberately **not** one of those layers. `CfnXxx` usage, escape hatches, `addPropertyOverride`, `cloudformation-include` and migrated templates all bypass L2, so an L2 guard covering the same mistake neither disqualifies a rule nor retires one.

That makes growth the normal state, and it has a consequence worth knowing before you upgrade: **new rules land in minor releases, so a minor upgrade can newly fail a `cdk synth` that passed yesterday.** That is intended, not a regression. If you need a frozen rule set, pin the version; to drop a single rule, `exclude: ['<rule-id>']`; to see everything without failing the build, `enforce: false`.

Rules move the other way too. Once the validation engine bundled in `aws-cdk-lib` starts blocking a constraint, the rule records the engine version that covers it and stops being evaluated on that engine or later — but only where that changes nothing about whether synth fails: with `enforce: false`, with `strict: true`, or when your app sets the context `@aws-cdk/core:validateAgainstDefaultRules: true`. In the default enforce mode the CDK reports its own engine's errors as warnings, so the rule keeps running and you may see both. Users on an older `aws-cdk-lib` keep the rule either way; it is deleted only once the minimum supported `aws-cdk-lib` bundles an engine that covers it.

## How it works

`Preflight.apply()` evaluates the rules with the [cloudformation-validate](https://github.com/aws-cloudformation/cloudformation-validate) Rust/WASM engine that ships inside `aws-cdk-lib` — no extra binaries, and no network access at synth time unless you opt in to `checkQuotas`, which calls AWS from a child process. In the default enforce mode the engine is invoked through a dedicated CDK validation plugin so that violations fail synthesis; with `enforce: false` the rules are instead injected into the CDK built-in `CloudFormationValidatePlugin` and reported as warnings.

Constraints that *can* be expressed in schemas or generic engine rules also make good upstream PRs to that engine, but nothing here waits on one — the upstream release cycle is deliberately slower than this pack's. Each rule's `meta.yaml` in [aws-preflight-rules](https://github.com/badmintoncryer/aws-preflight-rules) tracks its upstream status so that retirement stays bookkeeping.

## Requirements

- `aws-cdk-lib` >= 2.267.0, released 2026-08-27 (the first release that bundles the built-in CloudFormation validator). This is a recent release — an existing CDK app may need an upgrade before cdk-preflight can run.

## Contributing

The rules live in [aws-preflight-rules](https://github.com/badmintoncryer/aws-preflight-rules), which [terraform-provider-preflight](https://github.com/badmintoncryer/terraform-provider-preflight) uses too. Report false positives and missed errors there; its [AGENTS.md](https://github.com/badmintoncryer/aws-preflight-rules/blob/main/AGENTS.md) documents rule authoring and the verification gates (including real-deploy reproduction). This repository holds the CDK side: the plugin, the CLI and the GitHub Action. See [AGENTS.md](AGENTS.md), written for AI coding agents and humans alike.

## License

Apache-2.0
