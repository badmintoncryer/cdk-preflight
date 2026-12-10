package cdk_preflight

import rego.v1

# The API anchors the exclusion filter pattern at both ends (^[0-9a-zA-Z._*-]{1,128}$), while the
# registry schema leaves its end open (^[0-9a-zA-Z._*-]{1,128}), so "dev/*" passes the schema and the
# bundled engine and fails the create call (2026-12-10 us-east-1, CloudFormation and API, on both the
# repository and the creation template). Only the character set is checked here; the length is the schema's.
# Filters next to any other mutability are refused whatever they hold (pf-ecr-image-tag-mutability-filters).
_pf_ecrefv_ok := `^[0-9a-zA-Z._*-]*$`

violation contains make_diag_full("pf-ecr-exclusion-filter-value", "ERROR", name,
	sprintf("Properties.ImageTagMutabilityExclusionFilters[%d].ImageTagMutabilityExclusionFilterValue", [i]),
	sprintf("exclusion filter %v has a character outside letters, digits, '.', '_', '*' and '-'; the create call fails with \"Member must satisfy regular expression pattern: ^[0-9a-zA-Z._*-]{1,128}$\"", [v]),
	"Use only letters, digits, '.', '_', '-' and the '*' wildcard in the filter (no '/', '?' or spaces)",
	"https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ImageTagMutabilityExclusionFilter.html") if {
	some t in _pf_ecrlib_repo_types
	some name in resources_of_type(t)
	_pf_lit(name, "Properties.ImageTagMutability") in {"MUTABLE_WITH_EXCLUSION", "IMMUTABLE_WITH_EXCLUSION"}
	some it in flatten_list(name, "Properties.ImageTagMutabilityExclusionFilters")
	i := it.index
	v := _pf_lit(name, sprintf("Properties.ImageTagMutabilityExclusionFilters.%d.ImageTagMutabilityExclusionFilterValue", [i]))
	is_string(v)
	not regex.match(_pf_ecrefv_ok, v)
}
