# Step Functions CreateStateMachine / ValidateStateMachineDefinition: accepts 13 definitions and a logging configuration that AWS rejects (duplicate state names, empty Credentials, missing integration Parameters, Distributed Map without ExecutionType, ...)

## What happened

The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the message differs). The first five rows are definition checks: `ValidateStateMachineDefinition` on the emulator returns `OK` with no diagnostics and `CreateStateMachine` succeeds, while AWS returns `FAIL` and `CreateStateMachine` fails with `InvalidDefinition`.

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| Task with `"Credentials": {}` (no `RoleArn`) | `SCHEMA_VALIDATION_FAILED: The field 'RoleArn' is required but was missing at /States/A/Credentials` | accepted |
| The same state name `X` in two Parallel branches | `DUPLICATE_STATE_NAME: Duplicate State name: X at /States/P/Branches[1]/States/X` | accepted |
| Task `arn:aws:states:::lambda:invoke` without `Parameters` | `SCHEMA_VALIDATION_FAILED: Parameters field is required for resource ARN: arn:aws:states:::lambda:invoke at /States/A/Resource` | accepted |
| Map `ProcessorConfig: {"Mode": "DISTRIBUTED"}` without `ExecutionType` | `SCHEMA_VALIDATION_FAILED: These fields are required: [ExecutionType] at /States/M/ItemProcessor/ProcessorConfig` | accepted |
| Task `arn:aws:states:::lambda:invoke.sync` (an integration pattern Lambda does not offer) | `SCHEMA_VALIDATION_FAILED: The resource provided arn:aws:states:::lambda:invoke.sync is not recognized. The value is not a valid resource ARN, or the resource is not available in this region. at /States/A/Resource` | accepted |
| `CreateStateMachine` with a non-ASCII name (`cdkpf-テスト`) and `loggingConfiguration.level: ALL` to a log group | `InvalidLoggingConfiguration`: `1 validation error detected: Value 'arn:aws:states:...:stateMachine:cdkpf-テスト' at 'resourceId' failed to satisfy constraint: Member must satisfy regular expression pattern: ^[0-9A-Za-z.\/\-_:]+$` (the same name without logging is accepted on both) | accepted |
| A nested state without `Type` | `The field 'Type' is required at /States/P/Branches[0]/States/X` | rejected, but with `These fields are required: [Type] at ...` |

The same holds for these definitions (AWS: `validate-state-machine-definition` returns `FAIL`; emulator: `CreateStateMachine` succeeds):

| Definition (state `A` unless noted) | AWS diagnostic |
|---|---|
| `{"Type":"Pass","Output":{"a":1},"End":true}` (JSONPath state) | `The QueryLanguage is set to 'JSONPath', but field 'Output' is only supported for the 'JSONata' QueryLanguage` |
| Choice rule with `Next` inside an `And` operand | `Field 'Next' is not supported` |
| Wait `"Timestamp":"2026-01-01 00:00:00Z"` (space instead of `T`) | `String does not match RFC3339 timestamp` |
| Pass `"ResultPath":"$..a"` | `Value is not a Reference Path: Illegal '..'` |
| Task `"TimeoutSeconds":"1"` (string) | `Expected value of type Integer` |
| Map with both `ItemProcessor` and `Iterator` | `There should only be one of the following fields: [ItemProcessor, Iterator]` |
| Map `Label` of 41+ characters | `Invalid Label name: Label '...' for State '...' exceeds the 40-character limit allowed by the service` |
| `--type EXPRESS` with a Task on an activity ARN | `Express state machine does not support Activity ARN` |

Related existing issues: #52 (states missing a required member) and #592 (out-of-range Retry fields) cover other parts of the same validator; none of the rows above is listed there.

## What you expected

The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce

Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same `validate-state-machine-definition` calls against us-east-1 on 2026-12-10; every row was also confirmed through CloudFormation `AWS::StepFunctions::StateMachine` deploys that rolled back with the same message (2026-09-05 to 2026-12-10, ap-northeast-1).

```bash
v() { aws stepfunctions validate-state-machine-definition --definition "$1" --query '[result,diagnostics[0].message]' --output text; }
v '{"StartAt":"A","States":{"A":{"Type":"Task","Resource":"arn:aws:lambda:us-east-1:123456789012:function:Hello","Credentials":{},"End":true}}}'
v '{"StartAt":"P","States":{"P":{"Type":"Parallel","End":true,"Branches":[{"StartAt":"X","States":{"X":{"Type":"Pass","End":true}}},{"StartAt":"X","States":{"X":{"Type":"Pass","End":true}}}]}}}'
v '{"StartAt":"A","States":{"A":{"Type":"Task","Resource":"arn:aws:states:::lambda:invoke","End":true}}}'
v '{"StartAt":"M","States":{"M":{"Type":"Map","ItemProcessor":{"ProcessorConfig":{"Mode":"DISTRIBUTED"},"StartAt":"X","States":{"X":{"Type":"Pass","End":true}}},"End":true}}}'
v '{"StartAt":"A","States":{"A":{"Type":"Task","Resource":"arn:aws:states:::lambda:invoke.sync","Parameters":{"FunctionName":"arn:aws:lambda:us-east-1:123456789012:function:Hello"},"End":true}}}'
v '{"StartAt":"P","States":{"P":{"Type":"Parallel","Branches":[{"StartAt":"X","States":{"X":{"End":true}}}],"End":true}}}'

# logging with a non-ASCII state machine name
aws iam create-role --role-name sfn-repro --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"states.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
aws iam put-role-policy --role-name sfn-repro --policy-name logs --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["logs:CreateLogDelivery","logs:GetLogDelivery","logs:UpdateLogDelivery","logs:DeleteLogDelivery","logs:ListLogDeliveries","logs:PutLogEvents","logs:PutResourcePolicy","logs:DescribeResourcePolicies","logs:DescribeLogGroups","logs:CreateLogStream"],"Resource":"*"}]}'
aws logs create-log-group --log-group-name sfn-repro
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
aws stepfunctions create-state-machine --name 'cdkpf-テスト' --role-arn "arn:aws:iam::$ACCOUNT:role/sfn-repro" \
  --definition '{"StartAt":"A","States":{"A":{"Type":"Pass","End":true}}}' \
  --logging-configuration "{\"level\":\"ALL\",\"destinations\":[{\"cloudWatchLogsLogGroup\":{\"logGroupArn\":\"arn:aws:logs:us-east-1:$ACCOUNT:log-group:sfn-repro:*\"}}]}"
```
On the emulator the first five print `OK None`, the sixth prints `FAIL These fields are required: [Type]`, and the last call creates the state machine. On AWS the first six print `FAIL` with the messages in the table and the last call fails with `InvalidLoggingConfiguration`.

## Emulator version

```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround

We use the emulator as a first-pass oracle to screen Step Functions validation rules before confirming them on AWS. Each difference hides a real AWS rejection (or reports it with another message), so the emulator cannot screen those rules. Workaround: we confirm these cases on AWS directly.
