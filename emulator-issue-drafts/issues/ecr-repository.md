# ECR PutLifecyclePolicy / CreateRepositoryCreationTemplate / PutReplicationConfiguration: validation differs from AWS (archive storage class, sinceImagePulled, lifecycle schema, creation templates)

## What happened

The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse, or the message differs).

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| PutLifecyclePolicy, `countType: "sinceImagePulled"` (with `countUnit: "days"`) | accepted | InvalidParameterException `Lifecycle policy validation failure: instance failed to match exactly one schema (matched 0 out of 4)` |
| PutLifecyclePolicy, `storageClass: "archive"` + `countType: "sinceImageTransitioned"`, `countNumber: 90` | accepted | the same `matched 0 out of 4` rejection |
| PutLifecyclePolicy, `storageClass: "archive"` on a `sinceImagePushed` rule | `SINCE_IMAGE_PUSHED, SINCE_IMAGE_PULLED, and IMAGE_COUNT CountTypes can only be used with STANDARD storageClass` | accepted |
| PutLifecyclePolicy, an unknown key in a rule (`"extra": 1`) | `object instance has properties which are not allowed by the schema: ["extra"]` | accepted |
| PutLifecyclePolicy, 51 rules | `array is too long: must have at most 50 elements but instance has 51 elements` | accepted |
| PutLifecyclePolicy, `tagStatus: "Any"` (or `"TAGGED"`) | `instance value ("Any") not found in enum (possible values: ["tagged","untagged","any"])` | accepted |
| PutLifecyclePolicy, `countUnit: "DAYS"` | `instance value ("DAYS") not found in enum (possible values: ["days"])` | accepted |
| PutLifecyclePolicy, `action.type: "EXPIRE"` | `instance failed to match exactly one schema (matched 0 out of 2)` | accepted |
| PutLifecyclePolicy, `targetStorageClass: "ARCHIVE"` | `instance value ("ARCHIVE") not found in enum (possible values: ["archive"])` | accepted |
| PutLifecyclePolicy, `tagPatternList: ["a*b*c*d*e*"]` (5 wildcards) | `Invalid tag pattern provided. Total number of * must not exceed 4` | accepted |
| PutLifecyclePolicy, `rulePriority: "1"` (string), `1.5`, or `countNumber: 1.5` | `instance type (string) does not match any allowed primitive type (allowed: ["integer"])` (`(number)` for 1.5) | rejected with a different message: `Lifecycle policy parsing failure: Could not map policyString into LifecyclePolicy.` |
| CreateRepositoryCreationTemplate, `lifecyclePolicy` that is not JSON | `Lifecycle policy parsing failure: Could not map policyString into LifecyclePolicy.` | accepted (the template's lifecycle policy is not validated at all) |
| CreateRepositoryCreationTemplate, `imageTagMutability: IMMUTABLE_WITH_EXCLUSION` without filters | `ImageTagMutabilityExclusionFilters can't be null when imageTagMutability is set as IMMUTABLE_WITH_EXCLUSION` | accepted |
| CreateRepository, `imageTagMutability: IMMUTABLE_WITH_EXCLUSION` (or `MUTABLE_WITH_EXCLUSION`) without filters | `ImageTagMutabilityExclusionFilters can't be null when imageTagMutability is set as IMMUTABLE_WITH_EXCLUSION` | accepted |
| CreateRepositoryCreationTemplate, `imageTagMutability: MUTABLE` with an exclusion filter | `ImageTagMutabilityExclusionFilters are not allowed when imageTagMutability is set as MUTABLE` | accepted |
| CreateRepositoryCreationTemplate, `encryptionType: AES256` with `kmsKey: ""` | `Invalid encryption configuration: Encryption key should not be set for AES256 encryption.` | accepted |
| CreateRepositoryCreationTemplate, `encryptionConfiguration.kmsKey: alias/aws/ecr` | `ARN syntax must be valid` | rejected with a different message: `Member must satisfy regular expression pattern: ^$\|arn:aws...` |
| CreateRepository, `imageTagMutabilityExclusionFilters` without `imageTagMutability` | `ImageTagMutabilityExclusionFilters are not allowed when imageTagMutability is set as null` | rejected with `... is set as MUTABLE` |
| PutReplicationConfiguration, destination `region: "cn-north-1"` (other partition) | `Invalid region 'cn-north-1'` | accepted |

## What you expected

The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message. The first two rows look like the lifecycle-policy schema predates the ECR archive storage class and the `sinceImagePulled` / `sinceImageTransitioned` count types.

## Steps to reproduce

Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1 (account 000000000000). AWS results: same requests with the AWS CLI against ECR in us-east-1 on 2026-12-10 (the archive, unknown-key, 51-rule, integer and filter rows also confirmed through CloudFormation `AWS::ECR::Repository` / `AWS::ECR::RepositoryCreationTemplate` / `AWS::ECR::ReplicationConfiguration` deploys).

```bash
aws ecr create-repository --repository-name repro
# accepted by AWS, rejected by the emulator
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text '{"rules":[{"rulePriority":1,"selection":{"tagStatus":"any","countType":"sinceImagePulled","countUnit":"days","countNumber":30},"action":{"type":"expire"}}]}'
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text '{"rules":[{"rulePriority":1,"selection":{"tagStatus":"any","storageClass":"archive","countType":"sinceImageTransitioned","countUnit":"days","countNumber":90},"action":{"type":"expire"}}]}'
# rejected by AWS, accepted by the emulator
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text '{"rules":[{"rulePriority":1,"selection":{"tagStatus":"any","storageClass":"archive","countType":"sinceImagePushed","countUnit":"days","countNumber":30},"action":{"type":"expire"}}]}'
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text '{"rules":[{"rulePriority":1,"selection":{"tagStatus":"any","countType":"sinceImagePushed","countUnit":"days","countNumber":30},"action":{"type":"expire"},"extra":1}]}'
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text '{"rules":[{"rulePriority":1,"selection":{"tagStatus":"Any","countType":"sinceImagePushed","countUnit":"days","countNumber":30},"action":{"type":"expire"}}]}'
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text '{"rules":[{"rulePriority":1,"selection":{"tagStatus":"any","countType":"sinceImagePushed","countUnit":"DAYS","countNumber":30},"action":{"type":"expire"}}]}'
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text '{"rules":[{"rulePriority":1,"selection":{"tagStatus":"any","countType":"sinceImagePushed","countUnit":"days","countNumber":30},"action":{"type":"EXPIRE"}}]}'
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text '{"rules":[{"rulePriority":1,"selection":{"tagStatus":"any","countType":"sinceImagePushed","countUnit":"days","countNumber":30},"action":{"type":"transition","targetStorageClass":"ARCHIVE"}}]}'
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text '{"rules":[{"rulePriority":1,"selection":{"tagStatus":"tagged","tagPatternList":["a*b*c*d*e*"],"countType":"sinceImagePushed","countUnit":"days","countNumber":30},"action":{"type":"expire"}}]}'
python3 -c 'import json;print(json.dumps({"rules":[{"rulePriority":i+1,"selection":{"tagStatus":"tagged","tagPrefixList":["p%d"%i],"countType":"imageCountMoreThan","countNumber":1},"action":{"type":"expire"}} for i in range(51)]}))' > r51.json
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text file://r51.json
aws ecr create-repository-creation-template --prefix reprot --applied-for CREATE_ON_PUSH --lifecycle-policy 'not json not json not json not json not json not json not json not json not json not json not json'
aws ecr delete-repository-creation-template --prefix reprot
aws ecr create-repository-creation-template --prefix reprot --applied-for CREATE_ON_PUSH --image-tag-mutability IMMUTABLE_WITH_EXCLUSION
aws ecr delete-repository-creation-template --prefix reprot
aws ecr create-repository --repository-name repro3 --image-tag-mutability IMMUTABLE_WITH_EXCLUSION
aws ecr create-repository-creation-template --prefix reprot2 --applied-for CREATE_ON_PUSH --image-tag-mutability MUTABLE --image-tag-mutability-exclusion-filters filterType=WILDCARD,filter='dev*'
aws ecr create-repository-creation-template --prefix reprot3 --applied-for CREATE_ON_PUSH --encryption-configuration encryptionType=AES256,kmsKey=
aws ecr put-replication-configuration --replication-configuration '{"rules":[{"destinations":[{"region":"cn-north-1","registryId":"000000000000"}]}]}'
# rejected by both, with a different message
aws ecr put-lifecycle-policy --repository-name repro --lifecycle-policy-text '{"rules":[{"rulePriority":"1","selection":{"tagStatus":"any","countType":"sinceImagePushed","countUnit":"days","countNumber":30},"action":{"type":"expire"}}]}'
aws ecr create-repository-creation-template --prefix reprot --applied-for CREATE_ON_PUSH --encryption-configuration encryptionType=KMS,kmsKey=alias/aws/ecr
aws ecr create-repository --repository-name repro2 --image-tag-mutability-exclusion-filters filterType=WILDCARD,filter='dev*'
```

## Environment

- aws-emulator 1.0.1111 (LTS .deb), Linux x86_64, `EMULATOR_TELEMETRY=off`
- AWS CLI v2, Region us-east-1

Searched existing issues (open and closed) for `ECR`, `PutLifecyclePolicy`, `lifecycle ecr`, `PutReplicationConfiguration`, `RepositoryCreationTemplate`, `sinceImagePulled` on 2026-12-10: none covers these (#561 and #522 are other ECR features).
