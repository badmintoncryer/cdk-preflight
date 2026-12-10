## What happened


The emulator's PutTargets validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse).

| Request (PutTargets on a DISABLED rule with an event pattern) | AWS | Emulator 1.0.1111 |
|---|---|---|
| `BatchParameters.ArrayProperties.Size: 1` | ValidationException `Parameter ArrayProperties is not valid. Reason: Size must be in between 2 and 10000.` | accepted |
| `BatchParameters.RetryStrategy.Attempts: 11` | ValidationException `Parameter RetryStrategy is not valid. Reason: Attempts must be in between 1 and 10.` | accepted |
| `RedshiftDataParameters` with both `Sql` and `Sqls` | ValidationException `Parameter(s) not valid for target r. Reason: Either RedshiftDataParameters.sql or RedshiftDataParameters.sqls need to be provided, but not both` | accepted |
| `RedshiftDataParameters` with both `DbUser` and `SecretManagerArn` | ValidationException `... Reason: Either RedshiftDataParameters.dBUser or RedshiftDataParameters.secretsManagerArn could be provided, but not both` | accepted |
| Firehose or Batch target (and Redshift, SageMaker pipeline, SSM Run Command) without `RoleArn` | ValidationException `RoleArn is required for target arn:aws:firehose:...` | accepted (the emulator does ask for it on a Kinesis target) |
| `DeadLetterConfig.Arn` of a queue in another Region (`arn:aws:sqs:us-west-2:...`) | `Access to the resource arn:aws:sqs:us-west-2:...:q is denied. Reason: You must specify a dead letter queue in the same region.` | accepted |
| `InputTransformer.InputTemplate: "\"event was <aws.events.event.json> today\""` (the JSON-only variable in a string template) | ValidationException `InputTemplate for target j contains placeholder aws.events.event.json valid only for JSON template.` | accepted |
| `InputTransformer` with `InputTemplate: "\"got <detailType>\""` and **no** `InputPathsMap` | accepted (placeholders are only checked against an `InputPathsMap` that is given) | ValidationException `InputTemplate for target t2 contains invalid placeholder detailType.` |
| `SqsParameters: {"MessageGroupId": "g"}` on a Lambda target | accepted | ValidationException `Parameter(s) SqsParameters not supported for target: d5.` |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: same requests with the AWS CLI against EventBridge in us-east-1 on 2026-12-09 (account id replaced; none of the target resources need to exist for these checks).

```bash
A=000000000000
L=arn:aws:lambda:us-east-1:$A:function:F
R=arn:aws:iam::$A:role/r
aws events put-rule --name repro --event-pattern '{"source":["repro"]}' --state DISABLED
pt() { aws events put-targets --rule repro --targets "$1"; }
pt '[{"Id":"b1","Arn":"arn:aws:batch:us-east-1:'$A':job-queue/JQ","RoleArn":"'$R'","BatchParameters":{"JobDefinition":"jd","JobName":"jn","ArrayProperties":{"Size":1}}}]'
pt '[{"Id":"b2","Arn":"arn:aws:batch:us-east-1:'$A':job-queue/JQ","RoleArn":"'$R'","BatchParameters":{"JobDefinition":"jd","JobName":"jn","RetryStrategy":{"Attempts":11}}}]'
pt '[{"Id":"r","Arn":"arn:aws:redshift:us-east-1:'$A':cluster:c1","RoleArn":"'$R'","RedshiftDataParameters":{"Database":"db","DbUser":"u","Sql":"select 1","Sqls":["select 1"]}}]'
pt '[{"Id":"r2","Arn":"arn:aws:redshift:us-east-1:'$A':cluster:c1","RoleArn":"'$R'","RedshiftDataParameters":{"Database":"db","DbUser":"u","Sql":"select 1","SecretManagerArn":"arn:aws:secretsmanager:us-east-1:'$A':secret:x-AbCdEf"}}]'
pt '[{"Id":"d2","Arn":"arn:aws:firehose:us-east-1:'$A':deliverystream/d"}]'
pt '[{"Id":"d1","Arn":"'$L'","DeadLetterConfig":{"Arn":"arn:aws:sqs:us-west-2:'$A':q"}}]'
pt '[{"Id":"j","Arn":"'$L'","InputTransformer":{"InputTemplate":"\"event was <aws.events.event.json> today\""}}]'
pt '[{"Id":"t2","Arn":"'$L'","InputTransformer":{"InputTemplate":"\"got <detailType>\""}}]'
pt '[{"Id":"d5","Arn":"'$L'","SqsParameters":{"MessageGroupId":"g"}}]'
```
The first seven succeed on the emulator (`FailedEntryCount: 0`) and fail on AWS; the last two fail on the emulator and succeed on AWS.

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Related


- #591 (closed) covered `Input` + `InputPath` together and a non-JSON `Input`; 1.0.1111 rejects both like AWS. This report is about the other target parameters.
- #590 and #650 (both closed) covered cron expressions. 1.0.1111 still rejects some that AWS accepts (`cron(0 0 1 1 ? 2199)`, `cron(0 0 1 1 ? 1969)`, `cron(0 0 L-2 * ? *)`, `cron(0 0 ? * 8#1 *)`); if those fixes landed after 1.0.1111, nothing to add there.

## Impact and workaround


We use the emulator as a first-pass oracle to screen EventBridge validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
