## What happened


The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the error code or message differs).

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| CreateQueue `RedriveAllowPolicy: "{}"` (no `redrivePermission`) | InvalidAttributeValue `Invalid value for the parameter RedriveAllowPolicy. Reason: Amazon SQS can't create the redrive allow policy, as it’s in an unsupported format.` | accepted (GetQueueAttributes returns `{}`) |
| CreateQueue `RedriveAllowPolicy: {"sourceQueueArns":["arn:..."]}` (no `redrivePermission`) | InvalidAttributeValue `... can't create the redrive allow policy, as it’s in an unsupported format.` | InvalidParameterValue `... To specify one or more source queue ARNs, you must set redrivePermission to byQueue.` |
| CreateQueue `RedriveAllowPolicy: {"redrivePermission":"byQueue","sourceQueueArns":"arn:..."}` (one string, not a list) | InvalidAttributeValue `... can't create the redrive allow policy, as it’s in an unsupported format.` | InvalidParameterValue `... The redrive allow policy must be a JSON object whose sourceQueueArns parameter lists Amazon SQS queue ARNs.` |
| CreateQueue `RedriveAllowPolicy: '{"redrivePermission":"allowAll"'` (not valid JSON) | InvalidAttributeValue `... can't create the redrive allow policy, as it’s in an unsupported format.` | InvalidAttributeValue `... The redrive allow policy must be a JSON object whose sourceQueueArns parameter lists Amazon SQS queue ARNs.` |
| SetQueueAttributes with a queue **ARN** as `QueueUrl` | InvalidAddress `The address arn:aws:sqs:us-east-1:<account>:<name> is not valid for this endpoint.` | AWS.SimpleQueueService.NonExistentQueue `The specified queue does not exist.` |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message. In particular `redrivePermission` is required: AWS refuses a RedriveAllowPolicy without it whatever else it holds.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: same requests with the AWS CLI against SQS in us-east-1 on 2026-12-09 (the third and fourth rows also through CloudFormation `AWS::SQS::Queue` deploys that rolled back with the same message).

```bash
aws sqs create-queue --queue-name rap-empty --attributes '{"RedriveAllowPolicy":"{}"}'
aws sqs create-queue --queue-name rap-none --attributes '{"RedriveAllowPolicy":"{\"sourceQueueArns\":[\"arn:aws:sqs:us-east-1:000000000000:x\"]}"}'
aws sqs create-queue --queue-name rap-str --attributes '{"RedriveAllowPolicy":"{\"redrivePermission\":\"byQueue\",\"sourceQueueArns\":\"arn:aws:sqs:us-east-1:000000000000:x\"}"}'
aws sqs create-queue --queue-name rap-json --attributes '{"RedriveAllowPolicy":"{\"redrivePermission\":\"allowAll\""}'
aws sqs create-queue --queue-name pol
aws sqs set-queue-attributes --queue-url arn:aws:sqs:us-east-1:000000000000:pol --attributes '{"Policy":"{}"}'
```
The first succeeds on the emulator and fails on AWS; the others fail on both, with the different codes and messages in the table.

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen SQS validation rules before confirming them on AWS. The accepted `{}` hides a real AWS rejection; the different messages break matching on AWS's error text. Workaround: we confirm these cases on AWS directly.

---
