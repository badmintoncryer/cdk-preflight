package cdk_preflight

import rego.v1

# Sampling rule names are unique in an account and Region: the second of two rules with the same
# RuleName in one template fails with AlreadyExists while the first is created.
violation contains make_diag_full("pf-xray-samplingrule-name-unique", "ERROR", b,
	"Properties.SamplingRule.RuleName",
	msg,
	"Give each AWS::XRay::SamplingRule in the stack its own RuleName (1-32 characters); rules in other stacks of the same account and Region must not reuse it either",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-xray-samplingrule-samplingrule.html") if {
	rules := resources_of_type("AWS::XRay::SamplingRule")
	some a in rules
	some b in rules
	a < b
	va := _pf_lit(a, "Properties.SamplingRule.RuleName")
	is_string(va)
	_pf_lit(b, "Properties.SamplingRule.RuleName") == va
	msg := sprintf("RuleName '%s' is also used by %s; the second CreateSamplingRule fails with \"A resource with the same resourceName but a different internalId already exists\"", [va, a])
}
