## What happened


The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse, or the message differs).

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| Subscribe (https) with `DeliveryPolicy` `{"throttlePolicy":{"maxReceivesPerSecond":0}}` | InvalidParameter `Invalid parameter: Attributes Reason: DeliveryPolicy: throttlePolicy.maxReceivesPerSecond must be >= 1` | accepted |
| Subscribe with `RedrivePolicy.deadLetterTargetArn` in another Region (`arn:aws:sqs:eu-west-1:<account>:dlq`, subscription in us-east-1) | InvalidParameter `Invalid parameter: Attributes Reason: RedrivePolicy: deadLetterTargetArn must be in the same region as the subscription` | accepted |
| CreateTopic `MaximumMessageSize=262145`, then Subscribe protocol `https` | InvalidParameter `Invalid parameter: MaximumMessageSize greater than 262144 bytes is not supported for the following protocol: [https]` | accepted |
| SetTopicAttributes `Policy` with two statements and no `Sid` (or the same `Sid` twice) | InvalidParameter `Invalid parameter: Every policy statement must have a unique ID` | accepted |
| Subscribe of a standard queue to a **standard** topic with a **FIFO** dead-letter queue | accepted | InvalidParameter `RedrivePolicy: must use a standard queue as DLQ for a Standard Subscription to a Standard Topic.` (the mirror image of #464) |
| SetTopicAttributes with `--topic-arn <bare topic name>` | InvalidParameter `Invalid parameter: TopicArn Reason: An ARN must have at least 6 elements, not 1` | NotFound `Topic does not exist` |
| Attribute errors on CreateTopic / Subscribe (101-char `DisplayName`, `SignatureVersion=3`, FIFO `ArchivePolicy` `MessageRetentionPeriod` 366, `deadLetterTargetArn` that is an SNS ARN) | message starts `Invalid parameter: Attributes Reason: ...` | same text without `Attributes Reason: ` (e.g. `Invalid parameter: DisplayName`) |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1, account 000000000000. AWS results: the same requests with the AWS CLI against SNS in us-east-1 on 2026-12-09 (the first four also through CloudFormation `AWS::SNS::Subscription` / `AWS::SNS::TopicPolicy` deploys that rolled back with the same message).

```bash
A=arn:aws:sns:us-east-1:000000000000
aws sns create-topic --name t
aws sqs create-queue --queue-name q
aws sqs create-queue --queue-name dlq.fifo --attributes FifoQueue=true

# 1. throttlePolicy 0 (AWS: rejected)
aws sns subscribe --topic-arn $A:t --protocol https --notification-endpoint https://example.com/hook \
  --attributes '{"DeliveryPolicy":"{\"throttlePolicy\":{\"maxReceivesPerSecond\":0}}"}'
# 2. dead-letter queue in another Region (AWS: rejected)
aws sns subscribe --topic-arn $A:t --protocol sqs --notification-endpoint arn:aws:sqs:us-east-1:000000000000:q \
  --attributes '{"RedrivePolicy":"{\"deadLetterTargetArn\":\"arn:aws:sqs:eu-west-1:000000000000:dlq\"}"}'
# 3. large-message topic with an https subscription (AWS: rejected)
aws sns create-topic --name big --attributes MaximumMessageSize=262145
aws sns subscribe --topic-arn $A:big --protocol https --notification-endpoint https://example.com/
# 4. two statements without Sid (AWS: rejected)
aws sns set-topic-attributes --topic-arn $A:t --attribute-name Policy --attribute-value \
  '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sns:Publish","Resource":"arn:aws:sns:us-east-1:000000000000:t"},{"Effect":"Allow","Principal":{"Service":"cloudwatch.amazonaws.com"},"Action":"sns:Publish","Resource":"arn:aws:sns:us-east-1:000000000000:t"}]}'
# 5. standard topic, standard queue, FIFO dead-letter queue (AWS: accepted)
aws sns subscribe --topic-arn $A:t --protocol sqs --notification-endpoint arn:aws:sqs:us-east-1:000000000000:q \
  --attributes '{"RedrivePolicy":"{\"deadLetterTargetArn\":\"arn:aws:sqs:us-east-1:000000000000:dlq.fifo\"}"}'
# 6. topic name instead of ARN
aws sns set-topic-attributes --topic-arn t --attribute-name Policy --attribute-value '{}'
# 7. message wording
aws sns create-topic --name t3 --attributes DisplayName=$(printf 'a%.0s' {1..101})
```
1-4 succeed on the emulator and fail on AWS; 5 fails on the emulator and succeeds on AWS; 6 and 7 fail on both with different messages.

## Related


- #464 (the same DLQ-kind check, FIFO-topic direction): row 5 looks like the same check applied to standard topics, where AWS has no such rule at all.
- #458 (TracingConfig refused on a FIFO topic): we see it too in CreateTopic (`FifoTopic=true,TracingConfig=Active` -> `Invalid parameter: AttributeName`; AWS accepts, measured 2026-12-09) and do not repeat it here. Add as a comment on #458 if useful.

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen SNS validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
