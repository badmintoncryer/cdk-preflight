## What happened


The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse, or the message differs).

| Request (PutBucketReplication, versioned buckets) | AWS | Emulator 1.0.1164 |
|---|---|---|
| Two rules with the same `ID` | InvalidArgument `Rule Id must be unique` | accepted |
| `Priority: -1` | InvalidRequest `Priority must be between 0 and 2147483647.` | accepted |
| `Destination.StorageClass: "OUTPOSTS"` (also `EXPRESS_ONEZONE`) | MalformedXML | accepted |
| `Destination.Account: "111122223333"` without `AccessControlTranslation` | accepted (AWS checks the owner only with AccessControlTranslation) | InvalidArgument `The destination bucket owner is different from the one specified in Account` |
| `Metrics: {Status: Enabled, EventThreshold: {Minutes: 15}}` with no `ReplicationTime` | InvalidArgument `Metrics cannot contain an event threshold when ReplicationTime is not specified or Disabled` | accepted |
| `ReplicationTime` Enabled with `Metrics.Status: Disabled` | InvalidArgument `ReplicationTime and ReplicationMetrics should have the same status` | different message: `Metrics must be enabled when ReplicationTime is enabled` |
| `Destination.Bucket: "arn:aws:s3:::"` | InvalidArgument `Failed to parse bucket ARN` | different message: `ReplicationRule.Destination.Bucket must be the ARN of a bucket ...` |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: same requests with the AWS CLI against S3 in us-east-1 on 2026-12-09 (most also confirmed through CloudFormation `AWS::S3::Bucket` deploys that rolled back with the same message).

```bash
aws s3api create-bucket --bucket repl-src && aws s3api create-bucket --bucket repl-dst
aws s3api put-bucket-versioning --bucket repl-src --versioning-configuration Status=Enabled
aws s3api put-bucket-versioning --bucket repl-dst --versioning-configuration Status=Enabled
R='"Status":"Enabled","Filter":{"Prefix":"x"},"DeleteMarkerReplication":{"Status":"Disabled"}'
aws s3api put-bucket-replication --bucket repl-src --replication-configuration "{\"Role\":\"arn:aws:iam::000000000000:role/r\",\"Rules\":[{\"ID\":\"a\",\"Priority\":1,$R,\"Destination\":{\"Bucket\":\"arn:aws:s3:::repl-dst\"}},{\"ID\":\"a\",\"Priority\":2,$R,\"Destination\":{\"Bucket\":\"arn:aws:s3:::repl-dst\"}}]}"
aws s3api put-bucket-replication --bucket repl-src --replication-configuration "{\"Role\":\"arn:aws:iam::000000000000:role/r\",\"Rules\":[{\"ID\":\"a\",\"Priority\":-1,$R,\"Destination\":{\"Bucket\":\"arn:aws:s3:::repl-dst\"}}]}"
aws s3api put-bucket-replication --bucket repl-src --replication-configuration "{\"Role\":\"arn:aws:iam::000000000000:role/r\",\"Rules\":[{\"ID\":\"a\",\"Priority\":1,$R,\"Destination\":{\"Bucket\":\"arn:aws:s3:::repl-dst\",\"StorageClass\":\"OUTPOSTS\"}}]}"
aws s3api put-bucket-replication --bucket repl-src --replication-configuration "{\"Role\":\"arn:aws:iam::000000000000:role/r\",\"Rules\":[{\"ID\":\"a\",\"Priority\":1,$R,\"Destination\":{\"Bucket\":\"arn:aws:s3:::repl-dst\",\"Metrics\":{\"Status\":\"Enabled\",\"EventThreshold\":{\"Minutes\":15}}}}]}"
```
Each of these succeeds on the emulator and fails on AWS. The AWS results were measured with a real IAM role trusted by s3.amazonaws.com.

## Emulator version


```
Version: 1.0.1164
Release date: 2026.12.09
Commit: f54c039a66e39b3fb21bf049c3128d5a9686969e
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen S3 validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
