package cdk_preflight

import rego.v1

_pf_cfgsrt_err := "the rule create fails: a rule scope selects resources either by type or by tag, not both"

violation contains make_diag_full("pf-config-rule-scope-resource-tag-exclusive", "ERROR", name,
	"Properties.Scope",
	sprintf("Scope sets both ComplianceResourceTypes %v and TagKey; %s", [types, _pf_cfgsrt_err]),
	"Keep either Scope.ComplianceResourceTypes (optionally with ComplianceResourceId) or Scope.TagKey / TagValue; for both conditions, use two rules",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_Scope.html") if {
	some name in resources_of_type("AWS::Config::ConfigRule")
	sc := _pf_cfglib_scope(name)
	types := _pf_cfglib_list(sc, "ComplianceResourceTypes")
	count(types) > 0
	_pf_cfglib_present(sc, "TagKey")
}
