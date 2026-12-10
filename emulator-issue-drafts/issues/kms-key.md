## What happened


The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse, or the message differs).

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| `CreateKey --key-spec SM2 --key-usage SIGN_VERIFY` in us-east-1 | UnsupportedOperationException `KeySpec SM2 is not supported in this Region` | accepted |
| `CreateKey --key-spec ML_DSA_44 --key-usage SIGN_VERIFY --origin EXTERNAL` | ValidationException `KeySpec ML_DSA_44 is not supported for Origin EXTERNAL` | accepted |
| `CreateKey --policy` with a statement that has no `Resource` | MalformedPolicyDocumentException `Missing required field Resource` | accepted |
| `CreateKey --policy` with a root `kms:*` statement plus a statement whose condition operator is unknown (`StringEqualz`) | MalformedPolicyDocumentException (empty message) | accepted |
| `CreateKey --policy` whose only statement uses a lower-case operator (`stringequals`) | MalformedPolicyDocumentException (empty message; operators are case-sensitive) | MalformedPolicyDocumentException `The new key policy will not allow you to update the key policy in the future.` |
| `CreateKey --policy` with a root `kms:*` statement plus a statement whose principal is `arn:aws:sts::<account>:assumed-role/r/s` (one-character session name; also `assumed-role/r/` and `assumed-role/r`) | InvalidArnException `An ARN in the specified key policy is invalid.` | accepted |
| `CreateKey --policy` whose principal is a role that does not exist | MalformedPolicyDocumentException `Policy contains a statement with one or more invalid principals.` | MalformedPolicyDocumentException `The new key policy will not allow you to update the key policy in the future.` |
| `CreateKey --policy` of 32804 bytes (compact JSON) with two `arn:aws:iam::<account>:root` principals | accepted: KMS counts 32768 characters (whitespace is not counted and each account root ARN counts as the bare account id) | LimitExceededException `A key policy document can be at most 32768 bytes, but the request carried 32804.` |
| `CreateKey --policy` that is over the limit | LimitExceededException `Keys support only policies up to 32768 characters long in this region. The supplied policy was 33296 characters long.` (the same count for the compact and the pretty-printed document) | LimitExceededException `A key policy document can be at most 32768 bytes, but the request carried 33332.` (raw request bytes) |
| `CreateKey --key-spec HMAC_256` (no `--key-usage`) | ValidationException `You must specify a KeyUsage value for all KMS keys except for symmetric encryption keys.` | ValidationException `KeyUsage is required for KeySpec HMAC_256; it is optional only for a symmetric encryption KMS key. Specify one of GENERATE_VERIFY_MAC.` |
| `CreateAlias --alias-name alias/AWS/x` (or `alias/Aws/x`) | NotAuthorizedException `The alias name for a customer managed CMK cannot begin with alias/aws/.` (the prefix check ignores case) | accepted |
| `CreateAlias --alias-name alias/x:y` | ValidationException `alias/x:y contains invalid characters for an alias` | accepted |
| `ReplicateKey` to the primary key's own Region | `<region> cannot have a replica because it contains the primary.` (through CloudFormation `AWS::KMS::ReplicaKey`) | AlreadyExistsException `You can create only one replica of each primary key in each AWS Region.` |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message. For the key policy size, the emulator should count the policy the way KMS does, so that a policy AWS accepts is not refused.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1 (the emulator account is 000000000000). AWS results: the same requests with the AWS CLI against KMS in us-east-1 on 2026-12-09 and 2026-12-10, except two rows measured through CloudFormation in ap-northeast-1: the 32768-character policy (an `AWS::KMS::Key` with it reached CREATE_COMPLETE; the same document two characters longer, sent with the CLI, was refused with `The supplied policy was 32769 characters long.`) and the replica row (`AWS::KMS::ReplicaKey` rolled back with that message). The missing `Resource`, unknown-operator, assumed-role-session and alias-colon rows were also confirmed through CloudFormation deploys that rolled back.

```bash
R='arn:aws:iam::000000000000:root'
aws kms create-key --key-spec SM2 --key-usage SIGN_VERIFY
aws kms create-key --key-spec ML_DSA_44 --key-usage SIGN_VERIFY --origin EXTERNAL
aws kms create-key --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"$R\"},\"Action\":\"kms:*\"}]}"
aws kms create-key --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"$R\"},\"Action\":\"kms:*\",\"Resource\":\"*\"},{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"$R\"},\"Action\":\"kms:Encrypt\",\"Resource\":\"*\",\"Condition\":{\"StringEqualz\":{\"kms:CallerAccount\":\"111122223333\"}}}]}"
aws kms create-key --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"$R\"},\"Action\":\"kms:*\",\"Resource\":\"*\",\"Condition\":{\"stringequals\":{\"kms:CallerAccount\":\"000000000000\"}}}]}"
aws kms create-key --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"$R\"},\"Action\":\"kms:*\",\"Resource\":\"*\"},{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:sts::000000000000:assumed-role/r/s\"},\"Action\":\"kms:Encrypt\",\"Resource\":\"*\"}]}"
aws kms create-key --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::000000000000:role/no-such-role\"},\"Action\":\"kms:*\",\"Resource\":\"*\"}]}"
# a policy that KMS counts as exactly 32768 characters: 32804 bytes compact
python3 -c "
import json; R='$R'
s=[{'Sid':'root','Effect':'Allow','Principal':{'AWS':R},'Action':'kms:*','Resource':'*'},
   {'Sid':'tag','Effect':'Allow','Principal':{'AWS':R},'Action':'kms:Encrypt','Resource':'*','Condition':{'StringEquals':{'aws:PrincipalTag/cdkpf':'a'*32468}}}]
open('policy-32768.json','w').write(json.dumps({'Version':'2012-10-17','Statement':s},separators=(',',':')))"
aws kms create-key --policy file://policy-32768.json
aws kms create-key --key-spec HMAC_256
K=$(aws kms create-key --query KeyMetadata.KeyId --output text)
aws kms create-alias --alias-name alias/AWS/x --target-key-id "$K"
aws kms create-alias --alias-name alias/x:y --target-key-id "$K"
P=$(aws kms create-key --multi-region --query KeyMetadata.KeyId --output text)
aws kms replicate-key --key-id "$P" --replica-region us-east-1
```
SM2, ML_DSA_44 + EXTERNAL, the missing `Resource`, the `StringEqualz` statement, the one-character session principal and both aliases succeed on the emulator and fail on AWS; the 32804-byte policy fails on the emulator and succeeds on AWS (with the account id of the AWS account in place of 000000000000, which has the same length); the other rows fail on both with a different message.

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen KMS validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.

Related, not the same: the emulator holds at most 500 KMS keys, and keys scheduled for deletion keep counting until a restart (`LimitExceededException ... this emulator holds at most 500 KMS keys.`), so a long test run has to restart the emulator. That belongs to the capacity limits of #399.
