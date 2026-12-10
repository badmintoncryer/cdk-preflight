## What happened


The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse, or the message differs).

| Request (PutBucketNotificationConfiguration, bucket in us-east-1) | AWS | Emulator 1.0.1164 |
|---|---|---|
| SQS queue in us-west-2 (policy allows s3.amazonaws.com) | InvalidArgument `The notification destination service region is not valid for the bucket location constraint` | accepted |
| `Events: ["s3:ObjectCreated:* "]` (trailing space) | InvalidArgument `The event is not supported for notifications` | accepted, stored trimmed as `s3:ObjectCreated:*` |
| `Filter: {Key: {FilterRules: []}}` | MalformedXML | accepted, stored as `Filter: {Key: {}}` |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: same requests with the AWS CLI against S3 in us-east-1 on 2026-12-09 (most also confirmed through CloudFormation `AWS::S3::Bucket` deploys that rolled back with the same message).

```bash
aws s3api create-bucket --bucket notif-repro
Q=$(aws sqs create-queue --queue-name notif-q --region us-west-2 --query QueueUrl --output text)
# attach a queue policy that allows s3.amazonaws.com sqs:SendMessage, then:
aws s3api put-bucket-notification-configuration --bucket notif-repro --notification-configuration '{"QueueConfigurations":[{"QueueArn":"arn:aws:sqs:us-west-2:000000000000:notif-q","Events":["s3:ObjectCreated:*"]}]}'
```
The same with a us-east-1 queue and `"Events":["s3:ObjectCreated:* "]`, or with `"Filter":{"Key":{"FilterRules":[]}}`, also succeeds on the emulator and fails on AWS.

## Emulator version


```
Version: 1.0.1164
Release date: 2026.12.09
Commit: f54c039a66e39b3fb21bf049c3128d5a9686969e
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen S3 validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
