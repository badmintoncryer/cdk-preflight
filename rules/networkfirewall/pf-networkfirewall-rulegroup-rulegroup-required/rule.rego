package cdk_preflight

import rego.v1

# RuleGroup is optional in the registry schema (the API also takes the rules
# through fields CloudFormation does not have), so a rule group without it
# passes every layer below the service, which then refuses to create it
# (measured 2026-12-13, CreateRuleGroup DryRun: "STATEFUL type rule groups
# require the RuleGroup or Rules field." and the same for STATELESS).
# Absence is proven on the preprocessed document, so a RuleGroup written as a
# Ref or an Fn::If is present and not judged.
violation contains make_diag_full("pf-networkfirewall-rulegroup-rulegroup-required", "ERROR", name,
	"Properties.RuleGroup",
	sprintf("rule group %s has no RuleGroup; CreateRuleGroup answers \"%s type rule groups require the RuleGroup or Rules field.\"", [name, t]),
	"Add RuleGroup with a RulesSource (RulesString, RulesSourceList, StatefulRules or StatelessRulesAndCustomActions). CloudFormation has no other way to give the rules, and Capacity alone does not reserve an empty group",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-networkfirewall-rulegroup.html") if {
	some name in resources_of_type("AWS::NetworkFirewall::RuleGroup")
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "RuleGroup", "__pf_absent") == "__pf_absent"
	t := _pf_lit(name, "Properties.Type")
	t in {"STATEFUL", "STATELESS"}
}
