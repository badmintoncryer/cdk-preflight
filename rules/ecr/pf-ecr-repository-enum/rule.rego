package cdk_preflight

import rego.v1

# ImageTagMutability, EncryptionConfiguration.EncryptionType and the exclusion filter type are closed,
# case-sensitive enums. The bundled engine does not check them on these two types (measured 2026-12-10:
# "mutable", "aes256" and "PREFIX" pass it clean), while the CloudFormation handler rejects them with
# "Model validation failed (... failed validation constraint for keyword [enum])" and CreateRepository /
# CreateRepositoryCreationTemplate with "Member must satisfy enum value set". The sets track the ECR API
# model (test/list-refresh.test.ts). The empty string is left alone: whether CloudFormation sends it has
# not been measured.
_pf_ecrenum_mutability := {"MUTABLE", "IMMUTABLE", "MUTABLE_WITH_EXCLUSION", "IMMUTABLE_WITH_EXCLUSION"}

_pf_ecrenum_encryption := {"AES256", "KMS", "KMS_DSSE"}

_pf_ecrenum_filter_type := {"WILDCARD"}

_pf_ecrenum_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ecr-repository.html"

violation contains make_diag_full("pf-ecr-repository-enum", "ERROR", name, "Properties.ImageTagMutability",
	sprintf("ImageTagMutability %v is not a value ECR accepts (the enum is case-sensitive); the create call fails with \"failed validation constraint for keyword [enum]\"", [v]),
	"Use MUTABLE, IMMUTABLE, MUTABLE_WITH_EXCLUSION or IMMUTABLE_WITH_EXCLUSION (exact case)",
	_pf_ecrenum_url) if {
	some t in _pf_ecrlib_repo_types
	some name in resources_of_type(t)
	v := _pf_lit(name, "Properties.ImageTagMutability")
	is_string(v)
	v != ""
	not v in _pf_ecrenum_mutability
}

violation contains make_diag_full("pf-ecr-repository-enum", "ERROR", name, "Properties.EncryptionConfiguration.EncryptionType",
	sprintf("EncryptionType %v is not a value ECR accepts (the enum is case-sensitive); the create call fails with \"failed validation constraint for keyword [enum]\"", [v]),
	"Use AES256, KMS or KMS_DSSE (exact case)",
	_pf_ecrenum_url) if {
	some t in _pf_ecrlib_repo_types
	some name in resources_of_type(t)
	v := _pf_lit(name, "Properties.EncryptionConfiguration.EncryptionType")
	is_string(v)
	v != ""
	not v in _pf_ecrenum_encryption
}

violation contains make_diag_full("pf-ecr-repository-enum", "ERROR", name,
	sprintf("Properties.ImageTagMutabilityExclusionFilters[%d].ImageTagMutabilityExclusionFilterType", [i]),
	sprintf("ImageTagMutabilityExclusionFilterType %v is not a value ECR accepts; WILDCARD is the only filter type", [v]),
	"Use ImageTagMutabilityExclusionFilterType: WILDCARD",
	_pf_ecrenum_url) if {
	some t in _pf_ecrlib_repo_types
	some name in resources_of_type(t)
	some it in flatten_list(name, "Properties.ImageTagMutabilityExclusionFilters")
	i := it.index
	v := _pf_lit(name, sprintf("Properties.ImageTagMutabilityExclusionFilters.%d.ImageTagMutabilityExclusionFilterType", [i]))
	is_string(v)
	v != ""
	not v in _pf_ecrenum_filter_type
}
