package cdk_preflight

import rego.v1

_pf_cfgstl_err := "the rule create fails: PutConfigRule takes a scope tag key of at most 128 characters and a tag value of at most 256"

violation contains make_diag_full("pf-config-rule-scope-tag-length", "ERROR", name,
	"Properties.Scope.TagKey",
	sprintf("Scope.TagKey is %d characters; %s", [n, _pf_cfgstl_err]),
	"Shorten Scope.TagKey to 128 characters or fewer (the same limit as the tag key itself)",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_Scope.html") if {
	some name in resources_of_type("AWS::Config::ConfigRule")
	k := _pf_lit(name, "Properties.Scope.TagKey")
	is_string(k)
	n := count(k)
	n > 128
}

violation contains make_diag_full("pf-config-rule-scope-tag-length", "ERROR", name,
	"Properties.Scope.TagValue",
	sprintf("Scope.TagValue is %d characters; %s", [n, _pf_cfgstl_err]),
	"Shorten Scope.TagValue to 256 characters or fewer (the same limit as the tag value itself)",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_Scope.html") if {
	some name in resources_of_type("AWS::Config::ConfigRule")
	v := _pf_lit(name, "Properties.Scope.TagValue")
	is_string(v)
	n := count(v)
	n > 256
}
