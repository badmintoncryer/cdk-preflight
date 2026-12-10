## What happened


The emulator's validation differs from AWS for the requests below. The emulator accepts nine CreateUserPoolClient requests that AWS rejects. CreateUserPoolDomain rejects a ManagedLoginVersion that AWS accepts. DeleteUserPool deletes a pool that still has a domain, which AWS refuses.

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| CreateUserPoolClient `ClientName: "テスト"` (outside `[\w\s+=,.@()-]+`) | InvalidParameterException `1 validation error detected: Value 'テスト' at 'clientName' failed to satisfy constraint: Member must satisfy regular expression pattern: [\w\s+=,.@()-]+` | accepted |
| CreateUserPoolClient `ReadAttributes: ["custom:nosuch"]` (no such attribute in the pool) | InvalidParameterException `Invalid read attributes specified while creating a client` | accepted |
| CreateUserPoolClient `WriteAttributes: ["email_verified"]` | InvalidParameterException `Invalid write attributes specified while creating a client` | accepted |
| CreateUserPoolClient `AccessTokenValidity: 12`, `RefreshTokenValidity: 2`, units `hours` (access longer than refresh) | InvalidParameterException `Access and Id Token expiration times must be less than or equal to refresh token expiration times.` | accepted |
| CreateUserPoolClient `AnalyticsConfiguration: {ApplicationId}` without `RoleArn` / `ExternalId` | InvalidParameterException `Invalid analytics configuration given, either <application arn> or <application id, role arn, external id> are valid` | accepted |
| CreateUserPoolClient `AnalyticsConfiguration.ApplicationArn` in ap-northeast-1 (pool in us-east-1) | InvalidParameterException `The integration with Pinpoint is not supported for the requested ap-northeast-1 region.` | accepted |
| CreateUserPoolClient `SupportedIdentityProviders: ["NoSuch"]` (also `"Google"` or `"cognito"` with no such provider in the pool) | InvalidParameterException `The provider NoSuch does not exist for User Pool us-east-1_...` | accepted |
| CreateUserPoolClient `AllowedOAuthFlows: ["jwt_bearer"]` | InvalidOAuthFlowException `jwt_bearer is an invalid OAuth flow.` (the enum in AWS's validation message is `[implicit, client_credentials, code, jwt_bearer]`) | InvalidParameterException with enum `[implicit, client_credentials, code]` |
| CreateUserPoolDomain `ManagedLoginVersion: 3` (or `0`) | accepted (stored as `ManagedLoginVersion: 1`) | InvalidParameterException `ManagedLoginVersion must be one of [1, 2], not 3.` |
| DeleteUserPool on a pool that still has a domain | InvalidParameterException `User pool cannot be deleted. It has a domain configured that should be deleted first.` | deleted (the domain goes with it) |

Two more CreateUserPoolClient differences are already reported and are not repeated here: #600 (legacy `ExplicitAuthFlows` mixed with `ALLOW_` values) and #65 (`client_credentials` without a client secret).

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Start the emulator fresh (`aws-emulator`, defaults). Point AWS CLI v2 at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. The AWS results come from the same script run against Cognito in us-east-1 on 2026-12-09. Most client rows were also confirmed through CloudFormation `AWS::Cognito::UserPoolClient` deploys, which rolled back with the same message.

```bash
P=$(aws cognito-idp create-user-pool --pool-name repro --query UserPool.Id --output text)
c() { aws cognito-idp create-user-pool-client --user-pool-id $P --client-name c "$@"; }
c --client-name 'テスト'
c --read-attributes custom:nosuch
c --write-attributes email_verified
c --token-validity-units AccessToken=hours,RefreshToken=hours --access-token-validity 12 --refresh-token-validity 2
c --analytics-configuration ApplicationId=abcdef01234567890abcdef012345678
c --analytics-configuration ApplicationArn=arn:aws:mobiletargeting:ap-northeast-1:123456789012:apps/abcdef01234567890abcdef012345678
c --supported-identity-providers NoSuch
c --allowed-o-auth-flows jwt_bearer
aws cognito-idp create-user-pool-domain --user-pool-id $P --domain repro-$RANDOM --managed-login-version 3
aws cognito-idp delete-user-pool --user-pool-id $P
```
On AWS, the eight client calls fail, the domain call succeeds and the delete fails. On the emulator, the first seven client calls succeed, `jwt_bearer` fails with a different message, the domain call fails and the delete succeeds.

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen Cognito app-client validation rules before confirming them on AWS. Eleven of our 32 app-client, domain and resource-server rules could not be screened because the emulator accepts their failing case. The ManagedLoginVersion difference reports a rejection that AWS does not make. Workaround: we confirm these cases on AWS directly.
