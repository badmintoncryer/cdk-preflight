# Firehose CreateDeliveryStream: rejects S3 prefixes that AWS accepts, and words two rejections differently

## What happened

The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse, or the message differs).

| Request (CreateDeliveryStream, ExtendedS3DestinationConfiguration) | AWS | Emulator 1.0.1111 |
|---|---|---|
| `Prefix: "!{timestamp:yyyy/MM/dd}/"`, `ErrorOutputPrefix: "errors/"` (no expression in ErrorOutputPrefix) | accepted | InvalidArgumentException `The supplied prefix(es) do not satisfy the following constraint: ErrorOutputPrefix must contain at least one occurrence of !{firehose:error-output-type}` |
| `Prefix: "p/"`, `ErrorOutputPrefix: "e/!{timestamp:}/!{firehose:error-output-type}/"` (empty value in ErrorOutputPrefix) | accepted | InvalidArgumentException `The supplied prefix(es) do not satisfy the following constraint: Value to the right of colon () is an invalid keyword!` |
| `Prefix: "p/!{timestamp:}/"` (empty value in Prefix) | InvalidArgumentException `The supplied prefix(es) do not satisfy the following constraint: Invalid expression usage: p/!{timestamp:}/.Must be of the form !{<namespace>:<value>}` | InvalidArgumentException `... Value to the right of colon () is an invalid keyword!` |
| `ProcessingConfiguration.Processors: [{"Type":"RecordDeAggregation","Parameters":[]}]` (no SubRecordType) | InvalidArgumentException `SubRecordType has to be one of JSON, DELIMITED` | InvalidArgumentException `SubRecordType is required when RecordDeAggregation processor is used.` |

## What you expected

The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce

Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: same requests with the AWS CLI against Firehose in us-east-1 on 2026-12-10 (with a real bucket and a role Firehose can assume; the Prefix and SubRecordType rows also confirmed through CloudFormation `AWS::KinesisFirehose::DeliveryStream` deploys in ap-northeast-1 that rolled back with the same message).

```bash
aws iam create-role --role-name fhrepro --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"firehose.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
aws s3api create-bucket --bucket fhrepro-bucket
R=arn:aws:iam::000000000000:role/fhrepro; B=arn:aws:s3:::fhrepro-bucket
aws firehose create-delivery-stream --delivery-stream-name fhrepro-a --extended-s3-destination-configuration "{\"RoleARN\":\"$R\",\"BucketARN\":\"$B\",\"Prefix\":\"!{timestamp:yyyy/MM/dd}/\",\"ErrorOutputPrefix\":\"errors/\"}"
aws firehose create-delivery-stream --delivery-stream-name fhrepro-b --extended-s3-destination-configuration "{\"RoleARN\":\"$R\",\"BucketARN\":\"$B\",\"Prefix\":\"p/\",\"ErrorOutputPrefix\":\"e/!{timestamp:}/!{firehose:error-output-type}/\"}"
aws firehose create-delivery-stream --delivery-stream-name fhrepro-c --extended-s3-destination-configuration "{\"RoleARN\":\"$R\",\"BucketARN\":\"$B\",\"Prefix\":\"p/!{timestamp:}/\",\"ErrorOutputPrefix\":\"e/!{firehose:error-output-type}/\"}"
aws firehose create-delivery-stream --delivery-stream-name fhrepro-d --extended-s3-destination-configuration "{\"RoleARN\":\"$R\",\"BucketARN\":\"$B\",\"ProcessingConfiguration\":{\"Enabled\":true,\"Processors\":[{\"Type\":\"RecordDeAggregation\",\"Parameters\":[]}]}}"
```
The first two fail on the emulator and succeed on AWS; the last two fail on both, with different messages.

## Emulator version

```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround

We use the emulator as a first-pass oracle to screen Firehose validation rules before confirming them on AWS. The two false rejections report errors AWS does not make; the message differences break matching on the AWS error text. Workaround: we confirm these cases on AWS directly.

Related, not duplicated: #563 (dynamic partitioning `@uri` JQ filter).
