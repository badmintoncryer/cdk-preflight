package cdk_preflight

import rego.v1

# A repository takes a key id, alias or ARN in KmsKey, but a repository creation template takes only
# an ARN: an alias or a bare key id fails with "Invalid parameter at 'encryptionConfiguration.kmsKey'
# failed to satisfy constraint: 'ARN syntax must be valid'" (2026-12-10 us-east-1, CloudFormation and API).
# With AES256 a key of any form is already refused (pf-ecr-encryption-configuration), so only the KMS types are judged.
violation contains make_diag_full("pf-ecr-creation-template-kms-key-arn", "ERROR", name,
	"Properties.EncryptionConfiguration.KmsKey",
	sprintf("KmsKey %v is not an ARN; CreateRepositoryCreationTemplate accepts only a key ARN (\"ARN syntax must be valid\")", [v]),
	"Give the full key ARN (arn:aws:kms:<region>:<account>:key/<id>, e.g. Fn::GetAtt <Key>.Arn), not an alias or a key id",
	"https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_EncryptionConfigurationForRepositoryCreationTemplate.html") if {
	some name in resources_of_type("AWS::ECR::RepositoryCreationTemplate")
	_pf_lit(name, "Properties.EncryptionConfiguration.EncryptionType") in {"KMS", "KMS_DSSE"}
	v := _pf_lit(name, "Properties.EncryptionConfiguration.KmsKey")
	is_string(v)
	v != ""
	not startswith(v, "arn:")
}
