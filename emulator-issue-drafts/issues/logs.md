## What happened


The emulator's validation of CloudWatch Logs differs from AWS for the requests below (AWS rejects and the emulator accepts, or the reverse, or the code or message differs).

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| `PutMetricFilter` `metricNamespace: "AWS/Custom"` | InvalidParameterException `Metric namespaces starting with AWS/ are reserved for AWS.` | accepted |
| `PutMetricFilter` `fieldSelectionCriteria: "bogus criteria"` | InvalidParameterException `The provided field selection criteria is invalid` | accepted |
| `PutMetricFilter` term pattern `ERROR` with `metricValue: "$.latency"` | InvalidParameterException `The specified filter pattern requires metric values to be static numbers` | accepted |
| `PutMetricFilter` JSON pattern `{ $.a = "x" }` with `metricValue: "$a"`, or `[ip, size]` with `metricValue: "$.size"` | InvalidParameterException `Invalid metric transformation: metric value $a must be a valid number` | accepted |
| `PutMetricFilter` `emitSystemFieldDimensions: ["@source.log"]` | accepted | InvalidParameterException `Invalid emitSystemFieldDimensions value. Valid values are: [@aws.account, @aws.region]` |
| `PutMetricFilter` `emitSystemFieldDimensions: ["bogus"]` (and `PutSubscriptionFilter` `emitSystemFields: ["bogus"]`) | `The provided system fields are invalid. The supported system fields are - [@aws.region, @aws.account, @source.log]` | `Invalid emitSystemFieldDimensions value. Valid values are: [@aws.account, @aws.region]` (subscription: `Invalid emitSystemFields value. ...`) |
| `PutSubscriptionFilter` Lambda `destinationArn` together with a `roleArn` | InvalidParameterException `destinationArn for vendor lambda cannot be used with roleArn` | accepted |
| `PutSubscriptionFilter` `destinationArn` of an SNS topic | `PutSubscriptionFilter operation cannot work with destinationArn for vendor sns` | `destinationArn must be the ARN of a kinesis, firehose, lambda, logs resource` |
| `PutSubscriptionFilter` on a `DELIVERY` log group | `Vendor not supported for Delivery log class` | `This operation is only supported on the Standard log class.` |
| `PutRetentionPolicy` on a `DELIVERY` log group | ValidationException `This operation is not supported for Delivery log class` | accepted |
| `PutDataProtectionPolicy` on a `DELIVERY` log group | ValidationException `This operation is only supported on the Standard log class.` | accepted |
| `PutIndexPolicy` on an `INFREQUENT_ACCESS` log group | **ValidationException** `This operation is only supported on the Standard log class.` | **InvalidParameterException**, same text |
| `PutDataProtectionPolicy` with `DataIdentifier: ["EmailAddress"]` (not an ARN) | InvalidParameterException `EmailAddress is not a valid Data Identifier` | accepted |
| `PutDataProtectionPolicy` with `Version: "2012-10-17"` | InvalidParameterException `Policy Version must be 2021-06-01` | accepted |
| `PutDataProtectionPolicy` with three statements (Audit, Deidentify, a second Audit) | InvalidParameterException `Policy can only have two statements. One for Audit Operation and one for Deidentify Operation` | accepted |
| `PutDataProtectionPolicy` Audit statement `"Operation": {"Audit": {}}` (no `FindingsDestination`) | accepted | InvalidParameterException `the Audit action in policyDocument must contain a FindingsDestination object` |
| `PutDataProtectionPolicy` `"Operation": {"Deidentify": {}}` | `Only one de-identify config is allowed` | `the Deidentify action in policyDocument must contain a MaskConfig object` |
| `PutDataProtectionPolicy` `DataIdentifier: []` in both statements | `Statement DataIdentifier cannot be empty` | `the Audit block in policyDocument must include a DataIdentifier array of data identifiers` |
| `CreateLogGroup` `tags: {"aws:x": "v"}` | InvalidParameterException `Tags starting with 'AWS:' are reserved for AWS use.` | accepted |
| `CreateLogGroup` `logGroupName: "aws/emu-x"` | `Log groups starting with AWS/ are reserved for AWS.` | `logGroupName must not start with the string 'aws/'` |
| `PutIndexPolicy` `policyDocument: "{}"` | `Policy document should contain at least 1 field.` | `Policy document contains invalid JSON format.` |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against CloudWatch Logs in us-east-1 on 2026-12-09 (several also confirmed through CloudFormation deploys that rolled back with the same message).

```bash
aws logs create-log-group --log-group-name /repro
aws logs create-log-group --log-group-name /repro-delivery --log-group-class DELIVERY
aws logs create-log-group --log-group-name /repro-ia --log-group-class INFREQUENT_ACCESS
MT='metricName=m,metricNamespace=repro,metricValue=1'

# metric filters
aws logs put-metric-filter --log-group-name /repro --filter-name ns --filter-pattern ERROR --metric-transformations 'metricName=m,metricNamespace=AWS/Custom,metricValue=1'
aws logs put-metric-filter --log-group-name /repro --filter-name fsc --filter-pattern ERROR --metric-transformations "$MT" --field-selection-criteria 'bogus criteria'
aws logs put-metric-filter --log-group-name /repro --filter-name v1 --filter-pattern ERROR --metric-transformations 'metricName=m,metricNamespace=repro,metricValue=$.latency'
aws logs put-metric-filter --log-group-name /repro --filter-name v2 --filter-pattern '{ $.a = "x" }' --metric-transformations 'metricName=m,metricNamespace=repro,metricValue=$a'
aws logs put-metric-filter --log-group-name /repro --filter-name s1 --filter-pattern '{ $.a = "x" }' --metric-transformations "$MT" --emit-system-field-dimensions @source.log
aws logs put-metric-filter --log-group-name /repro --filter-name s2 --filter-pattern '{ $.a = "x" }' --metric-transformations "$MT" --emit-system-field-dimensions bogus

# subscription filters (any Lambda function in the account; AWS checks the vendor/role pairing first)
aws logs put-subscription-filter --log-group-name /repro --filter-name l1 --filter-pattern '' --destination-arn arn:aws:lambda:us-east-1:<account>:function:<fn> --role-arn arn:aws:iam::<account>:role/<role>
aws logs put-subscription-filter --log-group-name /repro --filter-name l2 --filter-pattern '' --destination-arn arn:aws:sns:us-east-1:<account>:t
aws logs put-subscription-filter --log-group-name /repro-delivery --filter-name l3 --filter-pattern '' --destination-arn arn:aws:lambda:us-east-1:<account>:function:<fn>

# log classes
aws logs put-retention-policy --log-group-name /repro-delivery --retention-in-days 7
aws logs put-data-protection-policy --log-group-identifier /repro-delivery --policy-document "$(cat ok.json)"
aws logs put-index-policy --log-group-identifier /repro-ia --policy-document '{"Fields":["a"]}'

# data protection policies: ok.json is the documented two-statement policy
#   {"Name":"p","Version":"2021-06-01","Statement":[
#     {"Sid":"audit","DataIdentifier":["arn:aws:dataprotection::aws:data-identifier/EmailAddress"],"Operation":{"Audit":{"FindingsDestination":{}}}},
#     {"Sid":"deidentify","DataIdentifier":["arn:aws:dataprotection::aws:data-identifier/EmailAddress"],"Operation":{"Deidentify":{"MaskConfig":{}}}}]}
# and each variant changes one thing: DataIdentifier "EmailAddress"; Version "2012-10-17"; a third (Audit) statement;
# Audit {} instead of {"FindingsDestination":{}}; Deidentify {} instead of {"MaskConfig":{}}; DataIdentifier [] in both statements.
aws logs put-data-protection-policy --log-group-identifier /repro --policy-document "$(cat variant.json)"

# log group names and tags
aws logs create-log-group --log-group-name /repro-tag --tags aws:x=v
aws logs create-log-group --log-group-name aws/repro
aws logs put-index-policy --log-group-identifier /repro --policy-document '{}'
```

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen CloudWatch Logs validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
