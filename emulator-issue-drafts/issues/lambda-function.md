# Lambda CreateFunction / CreateEventSourceMapping: error messages differ from AWS for missing Handler or Runtime, ImageUri on a .zip function, a mapping without an event source, and AT_TIMESTAMP without a timestamp

## What happened

For the requests below both AWS and the emulator reject the call with the same error code, but the emulator's message differs from AWS's. Tools that match on the AWS message (CloudFormation-based tests, retry logic, our own rule checks) see a different failure.

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| CreateFunction, .zip package, `Runtime` set, no `Handler` | InvalidParameterValueException `Runtime and Handler are mandatory parameters for functions created with deployment packages.` | InvalidParameterValueException `Handler is required if the deployment package is a .zip file archive` |
| CreateFunction, .zip package, `Handler` set, no `Runtime` | InvalidParameterValueException `Value 'runtime' is required, none supplied` | InvalidParameterValueException `Runtime is required if the deployment package is a .zip file archive` |
| CreateFunction with `Code.ImageUri`, no `PackageType` (defaults to Zip) | InvalidParameterValueException `Please provide a source for function code.` | InvalidParameterValueException `Please don't provide ImageUri when creating a function with packageType Zip.` |
| CreateEventSourceMapping with `FunctionName` only (no `EventSourceArn`, no `SelfManagedEventSource`) | InvalidParameterValueException `Unrecognized event source.` | InvalidParameterValueException `Exactly one of EventSourceArn and SelfManagedEventSource must be specified to name the event source of the mapping` |
| CreateEventSourceMapping on a Kinesis stream, `StartingPosition: AT_TIMESTAMP`, no `StartingPositionTimestamp` | InvalidParameterValueException `Need to specify a timestamp` | InvalidParameterValueException `1 validation error detected: Value null at 'startingPositionTimestamp' failed to satisfy constraint: Member must not be null.` |

## What you expected

The AWS column above: the same error code and the same message.

## Steps to reproduce

Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against Lambda in us-east-1 on 2026-12-10; the Handler, event-source and AT_TIMESTAMP rows were also confirmed through CloudFormation deploys (`AWS::Lambda::Function` / `AWS::Lambda::EventSourceMapping`) that rolled back with the AWS message.

```bash
printf 'def handler(e, c):\n    return 0\n' > index.py && zip f.zip index.py
aws iam create-role --role-name repro-fn --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
aws iam attach-role-policy --role-name repro-fn --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaKinesisExecutionRole
ROLE=arn:aws:iam::000000000000:role/repro-fn

# 1. no Handler / 2. no Runtime
aws lambda create-function --function-name repro-a --runtime python3.12 --role $ROLE --zip-file fileb://f.zip
aws lambda create-function --function-name repro-b --handler index.handler --role $ROLE --zip-file fileb://f.zip
# 3. ImageUri without PackageType
aws lambda create-function --function-name repro-c --runtime python3.12 --handler index.handler --role $ROLE \
  --code ImageUri=000000000000.dkr.ecr.us-east-1.amazonaws.com/repo:latest

# a working function and a stream for 4. and 5.
aws lambda create-function --function-name repro-f --runtime python3.12 --handler index.handler --role $ROLE --zip-file fileb://f.zip
aws kinesis create-stream --stream-name repro-s --shard-count 1
STREAM=$(aws kinesis describe-stream-summary --stream-name repro-s --query StreamDescriptionSummary.StreamARN --output text)
# 4. no event source
aws lambda create-event-source-mapping --function-name repro-f --batch-size 10
# 5. AT_TIMESTAMP without a timestamp
aws lambda create-event-source-mapping --function-name repro-f --event-source-arn $STREAM --starting-position AT_TIMESTAMP
```
Every call fails on both sides; compare the messages with the table.

## Emulator version

```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround

We use the emulator as a first-pass oracle to screen Lambda validation rules before confirming them on AWS, and match the rejection message against the one AWS returns. With a different message a rule that the emulator does reject cannot be qualified against it. Workaround: we confirm these cases on AWS directly.
