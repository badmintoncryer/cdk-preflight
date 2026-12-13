package cdk_preflight

import rego.v1

# StatefulDefaultActions is a plain string array in the schema. The service
# takes six values, case-sensitively (measured 2026-12-13, CreateFirewallPolicy
# DryRun with STRICT_ORDER: the six below are accepted one at a time; aws:pass,
# aws:drop, aws:reject_strict, AWS:DROP_STRICT and drop_strict answer
# "StatefulDefaultActions has invalid action, parameter: [<value>], context:
# StatefulDefaultActions"). Which of the six may be combined is
# pf-networkfirewall-policy-stateful-default-one-drop / -compatible.
_pf_nfwpsdv_valid := {
	"aws:drop_strict", "aws:drop_established", "aws:drop_established_app_layer",
	"aws:alert_strict", "aws:alert_established", "aws:alert_established_app_layer",
}

violation contains make_diag_full("pf-networkfirewall-policy-stateful-default-action-valid", "ERROR", name,
	"Properties.FirewallPolicy.StatefulDefaultActions",
	sprintf("StatefulDefaultActions names %s, which is not a stateful default action; CreateFirewallPolicy answers \"StatefulDefaultActions has invalid action, parameter: [%s], context: StatefulDefaultActions\"", [concat(", ", bad), bad[0]]),
	"Use aws:drop_strict or aws:drop_established (at most one drop action), optionally with aws:alert_strict or aws:alert_established, or the *_app_layer forms of those; aws:pass and aws:drop are stateless actions and have no stateful default counterpart (passing is what happens when no drop action is set)",
	"https://docs.aws.amazon.com/network-firewall/latest/developerguide/suricata-rule-evaluation-order.html") if {
	some name in resources_of_type("AWS::NetworkFirewall::FirewallPolicy")
	acts := object.get(_pf_nfwlib_fp(name), "StatefulDefaultActions", null)
	is_array(acts)

	# Under DEFAULT_ACTION_ORDER (also the default) any StatefulDefaultActions
	# is refused for the rule order first ("StatefulDefaultActions has invalid
	# rule order, parameter: [DEFAULT_ACTION_ORDER]", measured 2026-12-13 with
	# aws:drop and aws:drop_strict alike): that is
	# pf-networkfirewall-policy-stateful-default-strict-order.
	_pf_nfwlib_policy_rule_order(name) == "STRICT_ORDER"
	bad := [a |
		some a in acts
		_pf_is_lit(a)
		not a in _pf_nfwpsdv_valid
	]
	count(bad) > 0
}
