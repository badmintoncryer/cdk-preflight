## What happened


The emulator accepts the DynamoDB requests below, and AWS rejects them. (WarmThroughput below the on-demand initial throughput is the same kind of gap. It is already reported in #403 and is not repeated here.)

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| CreateTable with `SSESpecification: {Enabled: false, SSEType: KMS, KMSMasterKeyId: alias/aws/dynamodb}` | ValidationException `One or more parameter values were invalid: SSEType can not be specified if Enabled is false` | accepted (table created) |
| UpdateContinuousBackups with `PointInTimeRecoverySpecification: {PointInTimeRecoveryEnabled: false, RecoveryPeriodInDays: 10}` | ValidationException `Invalid Request: Cannot specify RecoveryPeriodInDays when disabling point-in-time recovery.` | accepted (`PointInTimeRecoveryStatus: DISABLED`) |
| CreateTable with a `ResourcePolicy` whose statement uses `NotPrincipal` (no `Principal`) | ValidationException `One or more parameter values were invalid: Invalid policy document: Has prohibited field NotPrincipal` | accepted (table created) |
| CreateTable with a `ResourcePolicy` statement that has both `Principal` and `NotPrincipal` | ValidationException `One or more parameter values were invalid: Invalid policy document: Has prohibited field NotPrincipal` | ValidationException `A Statement may carry Principal or NotPrincipal, not both` (message differs) |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against DynamoDB on 2026-12-09 (us-east-1). The NotPrincipal case was also confirmed through a CloudFormation `AWS::DynamoDB::Table` deploy in ap-northeast-1, which rolled back with the same message.

```bash
# 1. SSEType with SSE disabled
aws dynamodb create-table --table-name sse-repro \
  --attribute-definitions AttributeName=pk,AttributeType=S --key-schema AttributeName=pk,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST \
  --sse-specification Enabled=false,SSEType=KMS,KMSMasterKeyId=alias/aws/dynamodb

# 2. RecoveryPeriodInDays while disabling PITR
aws dynamodb create-table --table-name pitr-repro \
  --attribute-definitions AttributeName=pk,AttributeType=S --key-schema AttributeName=pk,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST
aws dynamodb wait table-exists --table-name pitr-repro
aws dynamodb update-continuous-backups --table-name pitr-repro \
  --point-in-time-recovery-specification PointInTimeRecoveryEnabled=false,RecoveryPeriodInDays=10

# 3. NotPrincipal in a resource policy
aws dynamodb create-table --table-name policy-repro \
  --attribute-definitions AttributeName=pk,AttributeType=S --key-schema AttributeName=pk,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST \
  --resource-policy '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"dynamodb:DeleteItem","Resource":"*"}]}'
```
All three succeed on the emulator and fail on AWS. Use your own account id in place of `000000000000` on AWS.

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen DynamoDB validation rules before confirming them on AWS. Each difference hides a real AWS rejection, so rules for these constraints cannot be screened on the emulator. Workaround: we confirm these cases on AWS directly.
