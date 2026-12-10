# Secrets Manager: GetRandomPassword, RotateSecret, PutResourcePolicy and CreateSecret validation differs from AWS (IncludeSpace, rate/cron schedules, policy grammar, "!" in names)

## What happened

The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse, or the error differs).

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| GetRandomPassword `ExcludeLowercase`, `ExcludeUppercase`, `ExcludeNumbers`, `ExcludePunctuation` all true, `IncludeSpace: true` | InvalidRequestException `All characters have been excluded from selection.` | accepted, returns a password of spaces |
| GetRandomPassword `IncludeSpace: true`, `PasswordLength: 4` (RequireEachIncludedType left at its default) | accepted (4 characters) | InvalidParameterException `Password length is too short based on the required types.` (space is counted as a required type) |
| RotateSecret `RotationRules.ScheduleExpression: "rate(24 hours)"` | InvalidParameterException `Rate in hour should be least 4 and less than 24.` | accepted |
| RotateSecret `ScheduleExpression: "cron(30 1 ? * SUN *)"` (minutes field not 0) | InvalidParameterException `Invalid schedule expression.` | accepted |
| RotateSecret `ScheduleExpression: "cron(0 0 1 * ? 2030)"` (year field not `*`) | InvalidParameterException `Invalid schedule expression.` | accepted |
| RotateSecret `RotationLambdaARN` in another Region (`arn:aws:lambda:eu-west-1:<account>:function:x`) | InvalidRequestException `Invalid rotation Lambda ARN. Ensure the ARN matches format arn:aws:lambda:us-east-1:<account>:function:<functionName>.` | AccessDeniedException `Secrets Manager cannot invoke the specified Lambda function. ...` |
| PutResourcePolicy, statement with `"Action": "s3:GetObject"` | MalformedPolicyDocumentException `The Action element can contain only * or secretsmanager actions.` | accepted |
| PutResourcePolicy, statement without `Resource` | MalformedPolicyDocumentException `A required element is missing from the policy.` | accepted |
| PutResourcePolicy, `Principal` an IAM role that does not exist | MalformedPolicyDocumentException `This resource policy contains an unsupported principal.` | accepted |
| PutResourcePolicy, `"Effect": "allow"` (lower case) | accepted | MalformedPolicyDocumentException `This resource policy contains a syntax error.` |
| CreateSecret `Name: "repro!a"` | InvalidParameterException `You provided an invalid name for the secret.` | ValidationException `Invalid name. Must be a valid name containing alphanumeric characters, or any of the following: -/_+=.@!` |
| CreateSecret `AddReplicaRegions: [{Region: <the secret's own Region>}]` | InvalidParameterException `Invalid replica region.` | InvalidParameterException `Invalid AddReplicaRegions. The secret is created in us-east-1, so it can't be replicated there.` |

## What you expected

The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce

Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against Secrets Manager in us-east-1 on 2026-12-10. The schedule, policy and name rows were also confirmed through CloudFormation (`AWS::SecretsManager::RotationSchedule` / `ResourcePolicy` / `Secret` deploys that rolled back with the same message).

```bash
# GetRandomPassword
aws secretsmanager get-random-password --exclude-lowercase --exclude-uppercase --exclude-numbers --exclude-punctuation --include-space --password-length 5
aws secretsmanager get-random-password --include-space --password-length 4

# RotateSecret needs a function that Secrets Manager may invoke
printf 'def handler(e, c):\n    return None\n' > index.py && zip f.zip index.py
aws iam create-role --role-name repro --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
aws lambda create-function --function-name repro --runtime python3.12 --handler index.handler --role arn:aws:iam::000000000000:role/repro --zip-file fileb://f.zip
aws lambda add-permission --function-name repro --statement-id sm --action lambda:InvokeFunction --principal secretsmanager.amazonaws.com
aws secretsmanager create-secret --name repro-a --secret-string x
FN=arn:aws:lambda:us-east-1:000000000000:function:repro
aws secretsmanager rotate-secret --secret-id repro-a --rotation-lambda-arn $FN --rotation-rules 'ScheduleExpression=rate(24 hours)' --no-rotate-immediately
aws secretsmanager rotate-secret --secret-id repro-a --rotation-lambda-arn $FN --rotation-rules 'ScheduleExpression=cron(30 1 ? * SUN *)' --no-rotate-immediately
aws secretsmanager rotate-secret --secret-id repro-a --rotation-lambda-arn $FN --rotation-rules 'ScheduleExpression=cron(0 0 1 * ? 2030)' --no-rotate-immediately
aws secretsmanager rotate-secret --secret-id repro-a --rotation-lambda-arn arn:aws:lambda:eu-west-1:000000000000:function:repro --rotation-rules AutomaticallyAfterDays=30 --no-rotate-immediately

# PutResourcePolicy
aws secretsmanager put-resource-policy --secret-id repro-a --resource-policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"s3:GetObject","Resource":"*"}]}'
aws secretsmanager put-resource-policy --secret-id repro-a --resource-policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"secretsmanager:GetSecretValue"}]}'
aws secretsmanager put-resource-policy --secret-id repro-a --resource-policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:role/does-not-exist"},"Action":"secretsmanager:GetSecretValue","Resource":"*"}]}'
aws secretsmanager put-resource-policy --secret-id repro-a --resource-policy '{"Version":"2012-10-17","Statement":[{"Effect":"allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"secretsmanager:GetSecretValue","Resource":"*"}]}'

# CreateSecret
aws secretsmanager create-secret --name 'repro!a' --secret-string x
aws secretsmanager create-secret --name repro-b --secret-string x --add-replica-regions Region=us-east-1
```
On the emulator, the first GetRandomPassword, the three schedule calls and the first three PutResourcePolicy calls succeed (AWS rejects them); the second GetRandomPassword and the lower-case `allow` policy fail (AWS accepts them); the other-Region function, `!` name and own-Region replica calls fail with a different error than AWS.

## Emulator version

```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Related

#319 (RotateSecret Duration longer than the interval) is about the same RotationRules validation; in 1.0.1111 that case is already rejected (`Duration cannot be greater than Rate in hour.`). The rows above are different checks.

## Impact and workaround

We use the emulator as a first-pass oracle to screen Secrets Manager validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
