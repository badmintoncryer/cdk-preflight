package cdk_preflight

import rego.v1

_pf_cfgcpr_err := "the rule create fails: PutConfigRule takes only the guard-2.x.x runtime (pattern guard\\-2\\.x\\.x)"

violation contains make_diag_full("pf-config-rule-custom-policy-runtime", "ERROR", name,
	"Properties.Source.CustomPolicyDetails.PolicyRuntime",
	sprintf("CustomPolicyDetails.PolicyRuntime is \"%s\"; %s", [rt, _pf_cfgcpr_err]),
	"Set PolicyRuntime to guard-2.x.x (Guard 1.x syntax is not accepted; migrate the policy text with `cfn-guard migrate` if needed)",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_CustomPolicyDetails.html") if {
	some name in resources_of_type("AWS::Config::ConfigRule")
	rt := _pf_lit(name, "Properties.Source.CustomPolicyDetails.PolicyRuntime")
	is_string(rt)
	not regex.match(`^guard-2\.x\.x$`, rt)
}
