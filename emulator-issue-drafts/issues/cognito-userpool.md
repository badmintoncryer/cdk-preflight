## What happened


The emulator's validation differs from AWS for the requests below. In every row except the LITE + `ENFORCED` row, AWS rejects and the emulator accepts.

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| CreateUserPool `PoolName: "テスト用"` (non-ASCII) | InvalidParameterException `1 validation error detected: Value 'テスト用' at 'poolName' failed to satisfy constraint: Member must satisfy regular expression pattern: [\w\s+=,.@-]+` | accepted |
| CreateUserPool `AliasAttributes: [email]` + `UsernameAttributes: [email]` | `Only one of the aliasAttributes or usernameAttributes can be set in a User pool.` | accepted |
| CreateUserPool `MfaConfiguration: ON` with no `SmsConfiguration` | `SMS configuration and Auto verification for phone_number are required when MFA is required/optional` | accepted |
| CreateUserPool `EmailConfiguration.EmailSendingAccount: DEVELOPER` with no `SourceArn` | `Source ARN is required to use DEVELOPER email sending owner` | accepted |
| CreateUserPool `AdminCreateUserConfig.InviteMessageTemplate.EmailMessage: "Welcome aboard."` (no `{username}` / `{####}`) | `1 validation error detected: Value 'Welcome aboard.' at 'adminCreateUserConfig.inviteMessage.emailMessage' failed to satisfy constraint: Member must satisfy regular expression pattern: ...` | accepted |
| same with `InviteMessageTemplate.SMSMessage: "Welcome aboard."` | same, at `adminCreateUserConfig.inviteMessage.smsMessage` | accepted |
| CreateUserPool `AdminCreateUserConfig.UnusedAccountValidityDays: 7` + `PasswordPolicy.TemporaryPasswordValidityDays: 7` | `Please use TemporaryPasswordValidityDays in PasswordPolicy instead of UnusedAccountValidityDays` | accepted |
| CreateUserPool `LambdaConfig.PreSignUp` = a function ARN in another Region (`arn:aws:lambda:ap-northeast-1:...`) | `Cross-region lambda functions are not supported` | accepted |
| CreateUserPool `LambdaConfig.KMSKeyID` in another Region (with `CustomEmailSender`) | `Encountered error when CreateGrant was attempted on the input KMS key - Invalid arn ap-northeast-1` | accepted |
| CreateUserPool `LambdaConfig.PreTokenGeneration` and `PreTokenGenerationConfig.LambdaArn` naming different functions | `Cannot use PreTokenGenerationLambda and PreTokenGeneration with different Lambda function ARN's` | accepted |
| CreateUserPool `Schema: [{Name: level, AttributeDataType: String, StringAttributeConstraints: {MinLength: "6", MaxLength: "5"}}]` | `Attribute custom:level cannot have a max length shorter than it's min length` | accepted |
| CreateUserPool `Schema` Number attribute with `MinValue: "2"`, `MaxValue: "1"` | `Attribute custom:n2 cannot have a max value smaller than it's min value` | accepted |
| CreateUserPool `Schema` custom attribute with `Required: true` | `Required custom attributes are not supported currently.` | accepted |
| CreateUserPool `Schema` with the custom attribute `dept` twice | `Duplicate custom attribute names custom:dept are not allowed in a user pool schema.` | accepted |
| CreateUserPool `Schema: [{Name: email, AttributeDataType: Number}]` | `You can not change AttributeDataType or set developerOnlyAttribute for standard schema attribute email` | accepted |
| CreateUserPool `Policies.SignInPolicy.AllowedFirstAuthFactors: [WEB_AUTHN]` (no `PASSWORD`) | `Password should be configured as one of the allowed first auth factors.` | accepted |
| CreateUserPool `UserAttributeUpdateSettings.AttributesRequireVerificationBeforeUpdate: [email]` with no `AutoVerifiedAttributes` | `All attributes in AttributesRequireVerificationBeforeUpdate must exist in AutoVerifiedAttributes` | accepted |
| SetUserPoolMfaConfig `MfaConfiguration: OFF` + `SoftwareTokenMfaConfiguration: {Enabled: true}` | `Invalid MFA configuration given, can't turn off MFA and configure an MFA together.` | accepted |
| SetUserPoolMfaConfig `MfaConfiguration: ON` + `EmailMfaConfiguration: {}` on a pool with the default (COGNITO_DEFAULT) email account | `Cannot set EmailMfaConfiguration when user pool EmailConfiguration contains an EmailSendingAccount of COGNITO_DEFAULT. Update the value of EmailSendingAccount.` | accepted |
| SetUserPoolMfaConfig `WebAuthnConfiguration.RelyingPartyId: "https://example.com/path"` (pool tier ESSENTIALS) | `RelyingPartyId contains invalid characters` | accepted |

| CreateUserPool `UserPoolTier: LITE` + `UserPoolAddOns.AdvancedSecurityMode: ENFORCED` | accepted (DescribeUserPool returns tier LITE and mode ENFORCED; `AUDIT` is accepted too) | FeatureUnavailableInTierException `The following features need to be disabled for the LITE pricing tier configured: Threat Protection` (the emulator accepts `AUDIT`) |
| CreateUserPool `UserPoolTier: ESSENTIALS` + `UserPoolAddOns.AdvancedSecurityMode: AUDIT` | FeatureUnavailableInTierException `The following features need to be disabled for the ESSENTIALS pricing tier configured: Threat Protection` (same as for `ENFORCED`) | accepted (the emulator rejects only `ENFORCED`) |

Apart from the last two rows, every AWS rejection is an `InvalidParameterException`. For `ESSENTIALS` + `ENFORCED`, AWS and the emulator agree: both return FeatureUnavailableInTierException. On AWS the Threat Protection tier check depends on the tier, not on the mode: it rejects ESSENTIALS with both `AUDIT` and `ENFORCED`, and it accepts LITE and PLUS with both. The emulator's check depends on the mode instead: it rejects `ENFORCED` on LITE and ESSENTIALS, and it accepts `AUDIT` on every tier.

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


We used a freshly started emulator (`aws-emulator -p <port>`, defaults) and AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, in Region us-east-1. For the AWS results, we sent the same requests with the AWS CLI to Cognito in us-east-1 on 2026-12-09. CloudFormation `AWS::Cognito::UserPool` deploys between 2026-09-03 and 2026-09-08 rolled back with the same messages.

```bash
aws cognito-idp create-user-pool --pool-name 'テスト用'
aws cognito-idp create-user-pool --pool-name r1 --alias-attributes email --username-attributes email
aws cognito-idp create-user-pool --pool-name r2 --mfa-configuration ON
aws cognito-idp create-user-pool --pool-name r3 --email-configuration EmailSendingAccount=DEVELOPER
aws cognito-idp create-user-pool --pool-name r4 --admin-create-user-config '{"InviteMessageTemplate":{"EmailMessage":"Welcome aboard."}}'
aws cognito-idp create-user-pool --pool-name r5 --lambda-config PreSignUp=arn:aws:lambda:ap-northeast-1:123456789012:function:f
aws cognito-idp create-user-pool --pool-name r6 --schema '[{"Name":"level","AttributeDataType":"String","StringAttributeConstraints":{"MinLength":"6","MaxLength":"5"}}]'
aws cognito-idp create-user-pool --pool-name r7 --schema '[{"Name":"dept","AttributeDataType":"String"},{"Name":"dept","AttributeDataType":"String"}]'
aws cognito-idp create-user-pool --pool-name r8 --schema '[{"Name":"email","AttributeDataType":"Number"}]'
aws cognito-idp create-user-pool --pool-name r9 --policies '{"SignInPolicy":{"AllowedFirstAuthFactors":["WEB_AUTHN"]}}'
aws cognito-idp create-user-pool --pool-name r10 --user-attribute-update-settings AttributesRequireVerificationBeforeUpdate=email

ID=$(aws cognito-idp create-user-pool --pool-name r11 --query UserPool.Id --output text)
aws cognito-idp set-user-pool-mfa-config --user-pool-id $ID --mfa-configuration OFF --software-token-mfa-configuration Enabled=true
aws cognito-idp set-user-pool-mfa-config --user-pool-id $ID --mfa-configuration OFF --web-authn-configuration RelyingPartyId=https://example.com/path

aws cognito-idp create-user-pool --pool-name r12 --user-pool-tier ESSENTIALS --user-pool-add-ons AdvancedSecurityMode=AUDIT
aws cognito-idp create-user-pool --pool-name r13 --user-pool-tier LITE --user-pool-add-ons AdvancedSecurityMode=ENFORCED
```
Every command except the last succeeds on the emulator and fails on AWS. The last command fails on the emulator and succeeds on AWS. (The CLI does not validate these values on the client side.)

## Related


- #542: on the emulator's CloudFormation, `MfaConfiguration: ON` with `EnabledMfas: [SOFTWARE_TOKEN_MFA]` fails with the SMS message. The CreateUserPool row above is the API-level counterpart. AWS returns that message for `MfaConfiguration: ON` on CreateUserPool. AWS does not return it when MFA is turned on through SetUserPoolMfaConfig with a software-token factor.
- #428 covers custom attribute constraints that are not enforced on user writes. This report is about validating the schema itself at CreateUserPool.

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen Cognito validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports a rejection that AWS does not make. As a workaround, we confirm these cases on AWS directly.
