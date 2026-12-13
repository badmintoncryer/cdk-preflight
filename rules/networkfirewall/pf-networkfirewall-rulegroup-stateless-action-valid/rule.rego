package cdk_preflight

import rego.v1

# A stateless rule's Actions is a plain string array in the schema. Custom
# action names cannot contain a colon, so an entry that starts with "aws:" can
# only be one of the three standard actions; anything else is rejected
# (measured 2026-12-13, CreateRuleGroup DryRun: [aws:alert_strict] and
# [aws:pass, aws:alert] answer "Actions is invalid, parameter: [<value>],
# context: StatelessRulesAndCustomActions.StatelessRules[Priority=1].RuleDefinition.Actions").
# Only the lower-case "aws:" prefix is judged.
_pf_nfwrslv_standard := {"aws:pass", "aws:drop", "aws:forward_to_sfe"}

violation contains make_diag_full("pf-networkfirewall-rulegroup-stateless-action-valid", "ERROR", name,
	sprintf("Properties.RuleGroup.RulesSource.StatelessRulesAndCustomActions.StatelessRules[%d].RuleDefinition.Actions", [i]),
	sprintf("this stateless rule names %s, which is not a stateless action; CreateRuleGroup answers \"Actions is invalid, parameter: [%s], context: StatelessRulesAndCustomActions.StatelessRules[...].RuleDefinition.Actions\"", [concat(", ", bad), bad[0]]),
	"Use one of aws:pass, aws:drop or aws:forward_to_sfe (plus, optionally, the name of a CustomActions entry). Alerting and rejecting are stateful: write them as a stateful rule group (RulesString or StatefulRules) and forward the traffic there with aws:forward_to_sfe",
	"https://docs.aws.amazon.com/network-firewall/latest/developerguide/rule-action.html") if {
	some [name, i, r] in _pf_nfwlib_stateless_rules

	# A STATEFUL group with stateless rules is refused for that first
	# ("StatelessRulesAndCustomActions is invalid, context:
	# RulesSource.StatelessRulesAndCustomActions", measured 2026-12-13 with
	# [aws:pass] and [aws:pass, aws:alert] alike), so only STATELESS is judged.
	_pf_lit(name, "Properties.Type") == "STATELESS"
	acts := object.get(r, ["RuleDefinition", "Actions"], null)
	is_array(acts)
	bad := [a |
		some a in acts
		_pf_is_lit(a)
		startswith(a, "aws:")
		not a in _pf_nfwrslv_standard
	]
	count(bad) > 0
}
