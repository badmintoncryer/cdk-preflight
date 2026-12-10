## What happened


The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts).

| Request (PutParameter, `--type String --value v` unless noted) | AWS | Emulator 1.0.1111 |
|---|---|---|
| `--value ''` | ValidationException `1 validation error detected: Value at 'value' failed to satisfy constraint: Member must have length greater than or equal to 1` | accepted |
| `--data-type Text` (or `aws:ec2:Image`) | ValidationException `The following data type is not supported: Text. (Data type names are all lowercase.)` | accepted (the emulator's own error for `boolean` lists `text aws:ec2:image aws:ssm:integration`, so the comparison seems case-insensitive) |
| name of 967 characters (`/` + 966 × `a`), i.e. 1012 characters once `arn:aws:ssm:us-east-1:<account>:parameter` is prefixed | AccessDeniedException (the parameter ARN exceeds 1011 characters; 966 is accepted) | accepted (rejected only above 2048) |
| `--tier Standard --policies '[]'` (also with `--tier` omitted) | ValidationException `You can't assign parameter policies to a standard-parameter tier. You must upgrade the parameter to use the advanced-parameter tier. ...` | accepted |
| `--tier Advanced`, ExpirationNotification with `"Before":"0"` | InvalidPolicyAttributeException `Attribute Before must be a positive integer.` | accepted |
| `--tier Advanced`, Expiration with `"Attributes":{}` | InvalidPolicyAttributeException `A valid Expiration policy must have an attribute of Timestamp.` | accepted |
| `--tier Advanced`, Expiration without `Attributes` | InvalidPolicyAttributeException `Mandatory policy attribute Attributes is missing.` | accepted |
| `--tier Advanced`, ExpirationNotification with only `"Unit":"Days"` | InvalidPolicyAttributeException `Mandatory policy attribute Before is missing.` | accepted |
| `--tier Advanced`, Expiration with `"Version":"2.0"` | InvalidPolicyAttributeException `Unsupported policy version.` | accepted |

Related but not the same: #342 (valid data types such as `boolean` are refused); this report is about invalid values being accepted.

## What you expected


The AWS column above: the emulator should reject these requests with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against SSM in us-east-1 on 2026-12-09 (all also confirmed through CloudFormation `AWS::SSM::Parameter` deploys that rolled back).

```bash
aws ssm put-parameter --name /repro/empty --type String --value ''
aws ssm put-parameter --name /repro/text --type String --value v --data-type Text
aws ssm put-parameter --name "/$(printf 'a%.0s' $(seq 966))" --type String --value v
aws ssm put-parameter --name /repro/std-policies --type String --value v --tier Standard --policies '[]'
EXP='{"Type":"Expiration","Version":"1.0","Attributes":{"Timestamp":"2030-01-01T00:00:00.000Z"}}'
aws ssm put-parameter --name /repro/before0 --type String --value v --tier Advanced --policies "[$EXP,{\"Type\":\"ExpirationNotification\",\"Version\":\"1.0\",\"Attributes\":{\"Before\":\"0\",\"Unit\":\"Days\"}}]"
aws ssm put-parameter --name /repro/no-ts --type String --value v --tier Advanced --policies '[{"Type":"Expiration","Version":"1.0","Attributes":{}}]'
aws ssm put-parameter --name /repro/no-attrs --type String --value v --tier Advanced --policies '[{"Type":"Expiration","Version":"1.0"}]'
aws ssm put-parameter --name /repro/no-before --type String --value v --tier Advanced --policies "[$EXP,{\"Type\":\"ExpirationNotification\",\"Version\":\"1.0\",\"Attributes\":{\"Unit\":\"Days\"}}]"
aws ssm put-parameter --name /repro/v2 --type String --value v --tier Advanced --policies '[{"Type":"Expiration","Version":"2.0","Attributes":{"Timestamp":"2030-01-01T00:00:00.000Z"}}]'
```
All succeed on the emulator and fail on AWS.

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen SSM validation rules before confirming them on AWS. Each row hides a real AWS rejection. Workaround: we confirm these cases on AWS directly.
