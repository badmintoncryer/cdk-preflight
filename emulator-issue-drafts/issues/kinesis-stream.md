# Kinesis: CreateStream, EnableEnhancedMonitoring and PutResourcePolicy accept inputs AWS rejects; cross-Region ARNs and policy errors give different errors

## What happened

The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse, or the error differs).

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| CreateStream `--shard-count 1 --warm-throughput-mi-bps 100` | InvalidArgumentException `Either 'warmThroughputMiBps' or 'shardCount' can be set but not both` | accepted |
| EnableEnhancedMonitoring `--shard-level-metrics ALL IncomingBytes` | InvalidArgumentException `Metric list cannot have ALL with other metric names.` | accepted (stores all seven metrics) |
| PutResourcePolicy, statement `"Resource": "*"` | InvalidArgumentException `Policy validation error: Resource policy contains invalid statement at line 1, column 38: The resource policy's resource must be the same as the resource ARN.` | accepted |
| PutResourcePolicy, statement `"Action": "kinesis:*"` (also `"kinesis:Get*"`, `"*"`) | InvalidArgumentException `... The resource policy cannot contain invalid actions: [kinesis:*].` | accepted |
| PutResourcePolicy, statement with `"Effect": "allow"` (lower case) | accepted | InvalidArgumentException `Policy validation error: Invalid effect: allow` |
| PutResourcePolicy, policy without `Version` | InvalidArgumentException `Policy validation error: Missing required field Version` | accepted |
| PutResourcePolicy, statement without `Resource` (and no `NotResource`) | InvalidArgumentException `Policy validation error: Missing required field Resource` | accepted |
| PutResourcePolicy, statement with `NotAction` instead of `Action` | InvalidArgumentException `Policy validation error: Has prohibited field NotAction` | accepted |
| PutResourcePolicy, statement without `Principal` | InvalidArgumentException `Policy validation error: Missing required field Principal` | InvalidArgumentException `Policy validation error: This policy contains invalid Json` |
| PutResourcePolicy, `"Statement": []` | `Policy validation error: Could not parse the policy: Statement is empty!` | `... This policy contains invalid Json` |
| PutResourcePolicy, statement without `Effect` | `Policy validation error: Missing required field Effect` | `... This policy contains invalid Json` |
| PutResourcePolicy, statement without `Action` / with `"Action": []` | `Policy validation error: Missing required field Action` / `... Missing required field Action cannot be empty!` | `... This policy contains invalid Json` |
| PutResourcePolicy, `"Version": "2012-10-18"` | `Policy validation error: The policy must contain a valid version string` | `... This policy contains invalid Json` |
| PutResourcePolicy / RegisterStreamConsumer with a stream ARN in another Region (`arn:aws:kinesis:us-west-2:...`) | InvalidArgumentException `The region specified in the ARN '<arn>' does not match the endpoint region` | ResourceNotFoundException `Stream <name> under account 000000000000 not found.` |
| StartStreamEncryption `--key-id arn:aws:kms:us-west-2:123456789012:key/<uuid>` | KMSNotFoundException `Invalid arn us-west-2` | KMSNotFoundException `Key '<arn>' does not exist` |
| StartStreamEncryption `--key-id aws/kinesis` (no `alias/` prefix) | KMSNotFoundException `Invalid keyId 'aws/kinesis'` | KMSNotFoundException `Key 'aws/kinesis' does not exist` |
| PutResourcePolicy with an invalid statement (e.g. a `logs:` action) | message locates the statement as `at line 1, column 38` | message locates it by Sid (`at x`) |
| 21st RegisterStreamConsumer on one stream | LimitExceededException `This request exceeds the limit on the number of allowable consumers for a stream for this account. ... Maximum number of consumers (enhanced fan-out and queues combined) per stream: 20. ...` | LimitExceededException `stream <arn> already has 20 registered consumers; ...` |

## What you expected

The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce

Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against Kinesis in us-east-1 on 2026-12-10.

```bash
aws kinesis create-stream --stream-name repro --shard-count 1
A=arn:aws:kinesis:us-east-1:000000000000:stream/repro   # the stream's ARN
P() { echo '{"Version":"2012-10-17","Statement":[{"Sid":"x","Effect":"'"${3:-Allow}"'","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"'"$1"'","Resource":"'"$2"'"}]}'; }

aws kinesis create-stream --stream-name repro2 --shard-count 1 --warm-throughput-mi-bps 100      # AWS rejects
aws kinesis enable-enhanced-monitoring --stream-name repro --shard-level-metrics ALL IncomingBytes # AWS rejects
aws kinesis put-resource-policy --resource-arn $A --policy "$(P kinesis:GetRecords '*')"          # AWS rejects
aws kinesis put-resource-policy --resource-arn $A --policy "$(P 'kinesis:*' $A)"                  # AWS rejects
aws kinesis put-resource-policy --resource-arn $A --policy "$(P kinesis:GetRecords $A allow)"     # AWS accepts, emulator rejects
aws kinesis put-resource-policy --resource-arn $A --policy '{"Statement":[{"Sid":"x","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"kinesis:GetRecords","Resource":"'$A'"}]}'   # AWS rejects (no Version)
aws kinesis put-resource-policy --resource-arn $A --policy '{"Version":"2012-10-17","Statement":[{"Sid":"x","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"kinesis:GetRecords"}]}'   # AWS rejects (no Resource)
aws kinesis put-resource-policy --resource-arn $A --policy '{"Version":"2012-10-17","Statement":[{"Sid":"x","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"NotAction":"kinesis:PutRecord","Resource":"'$A'"}]}'   # AWS rejects
aws kinesis put-resource-policy --resource-arn $A --policy '{"Version":"2012-10-17","Statement":[{"Sid":"x","Effect":"Allow","Action":"kinesis:GetRecords","Resource":"'$A'"}]}'
aws kinesis put-resource-policy --resource-arn $A --policy '{"Version":"2012-10-17","Statement":[]}'
aws kinesis put-resource-policy --resource-arn ${A/us-east-1/us-west-2} --policy "$(P kinesis:GetRecords ${A/us-east-1/us-west-2})"
aws kinesis register-stream-consumer --stream-arn ${A/us-east-1/us-west-2} --consumer-name c
aws kinesis start-stream-encryption --stream-name repro --encryption-type KMS --key-id arn:aws:kms:us-west-2:123456789012:key/11111111-2222-3333-4444-555555555555
aws kinesis start-stream-encryption --stream-name repro --encryption-type KMS --key-id aws/kinesis
for i in $(seq 1 21); do aws kinesis register-stream-consumer --stream-arn $A --consumer-name c$i; done
```
The first four and the three after the lower-case `allow` call succeed on the emulator and fail on AWS; the lower-case `allow` call fails on the emulator and succeeds on AWS (AWS stores it as `Allow`); the rest fail on both with a different error.

## Emulator version

```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround

We use the emulator as a first-pass oracle to screen Kinesis validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.

Related, not duplicated here: #327 (IncreaseStreamRetentionPeriod rejects an unchanged value), #336 (tagging APIs reject consumer ARNs).
