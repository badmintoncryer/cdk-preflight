package cdk_preflight

import rego.v1

# The registry schema closes DetailType (BASIC, FULL) and Status (ENABLED, DISABLED), and the bundled
# engine reports a value outside them only as a warning (W3030). The values are case-sensitive:
# CreateNotificationRule rejects "basic" and "enabled" (api-probe 2026-12-18).
_pf_csnenum_allowed := {"DetailType": {"BASIC", "FULL"}, "Status": {"ENABLED", "DISABLED"}}

_pf_csnenum_text := {"DetailType": "BASIC or FULL", "Status": "ENABLED or DISABLED"}

violation contains make_diag_full("pf-codestar-notification-enum-values", "ERROR", name,
	sprintf("Properties.%s", [k]),
	sprintf("%s '%s' is not %s; the values are case-sensitive and the notification rule is rejected", [k, v, _pf_csnenum_text[k]]),
	sprintf("Write %s exactly as %s (upper case)", [k, _pf_csnenum_text[k]]),
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_CreateNotificationRule.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	some k, allowed in _pf_csnenum_allowed
	v := _pf_lit(name, sprintf("Properties.%s", [k]))
	is_string(v)
	not v in allowed
}
