package cdk_preflight

import rego.v1

# The registry schema closes Type with the enum [STATELESS, STATEFUL], but the
# bundled engine does not check it (measured 2026-12-13: a rule group with
# Type "stateful" is clean in the bare engine). CloudFormation's own schema
# check stops the stack with a message that names no property, and the API
# compares the value case-sensitively (CreateRuleGroup DryRun with "stateful"
# answers "The rule group type isn't valid. Enter a valid type, and try again.").
violation contains make_diag_full("pf-networkfirewall-rulegroup-type-valid", "ERROR", name,
	"Properties.Type",
	sprintf("rule group Type is \"%s\"; the registry schema allows only STATELESS or STATEFUL (upper case), and CloudFormation stops the stack with \"Validation failed with 1 error(s)\" without naming the property", [t]),
	"Write Type: STATEFUL or Type: STATELESS, in upper case. The type cannot be changed later: a new Type replaces the rule group",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-networkfirewall-rulegroup.html") if {
	some name in resources_of_type("AWS::NetworkFirewall::RuleGroup")
	t := _pf_lit(name, "Properties.Type")
	is_string(t)
	not t in {"STATELESS", "STATEFUL"}
}
