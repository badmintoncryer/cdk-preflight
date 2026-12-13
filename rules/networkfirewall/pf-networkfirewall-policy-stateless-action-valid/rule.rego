package cdk_preflight

import rego.v1

# StatelessDefaultActions and StatelessFragmentDefaultActions are plain string
# arrays in the schema. Next to the three standard actions they may hold custom
# action names, which cannot contain a colon, so an entry that starts with
# "aws:" can only be a standard action; anything else there is rejected
# (measured 2026-12-13, CreateFirewallPolicy DryRun: aws:alert, aws:reject,
# aws:custom, aws:alert_strict and aws:drop_strict all answer "<key> is invalid,
# parameter: [<value>], context: <key>"). Only the lower-case "aws:" prefix is
# judged: "AWS:PASS" was accepted in the same run.
_pf_nfwpslv_standard := {"aws:pass", "aws:drop", "aws:forward_to_sfe"}

_pf_nfwpslv_bad(name, key) := bad if {
	acts := object.get(_pf_nfwlib_fp(name), key, null)
	is_array(acts)
	bad := [a |
		some a in acts
		_pf_is_lit(a)
		startswith(a, "aws:")
		not a in _pf_nfwpslv_standard
	]
	count(bad) > 0
}

violation contains make_diag_full("pf-networkfirewall-policy-stateless-action-valid", "ERROR", name,
	"Properties.FirewallPolicy.StatelessDefaultActions",
	sprintf("StatelessDefaultActions names %s, which is not a stateless action; CreateFirewallPolicy answers \"StatelessDefaultActions is invalid, parameter: [%s], context: StatelessDefaultActions\"", [concat(", ", bad), bad[0]]),
	"Use one of aws:pass, aws:drop or aws:forward_to_sfe (plus, optionally, the name of a StatelessCustomActions entry). The aws:*_strict and aws:*_established actions belong in StatefulDefaultActions, and only with STRICT_ORDER",
	"https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_FirewallPolicy.html") if {
	some name in resources_of_type("AWS::NetworkFirewall::FirewallPolicy")
	bad := _pf_nfwpslv_bad(name, "StatelessDefaultActions")
}

violation contains make_diag_full("pf-networkfirewall-policy-stateless-action-valid", "ERROR", name,
	"Properties.FirewallPolicy.StatelessFragmentDefaultActions",
	sprintf("StatelessFragmentDefaultActions names %s, which is not a stateless action; CreateFirewallPolicy answers \"StatelessFragmentDefaultActions is invalid, parameter: [%s], context: StatelessFragmentDefaultActions\"", [concat(", ", bad), bad[0]]),
	"Use one of aws:pass, aws:drop or aws:forward_to_sfe (plus, optionally, the name of a StatelessCustomActions entry). The aws:*_strict and aws:*_established actions belong in StatefulDefaultActions, and only with STRICT_ORDER",
	"https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_FirewallPolicy.html") if {
	some name in resources_of_type("AWS::NetworkFirewall::FirewallPolicy")
	bad := _pf_nfwpslv_bad(name, "StatelessFragmentDefaultActions")
}
