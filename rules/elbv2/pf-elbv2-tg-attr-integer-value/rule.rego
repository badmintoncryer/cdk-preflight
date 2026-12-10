package cdk_preflight

import rego.v1

# The second-valued target group attributes are parsed as integers: "30.0", "3e1"
# and an out-of-range "99999999999" fail with "The value of '<key>' must be a
# valid integer" (measured for each key below), while "+30", " 30" and "30 " are accepted
# (measured on deregistration_delay.timeout_seconds). The range rules (pf-elbv2-tg-slow-start-range and friends) only read values
# that already are integers, so they stay silent on these. An empty value fails with a
# different message and is left out.

_pf_elbtaiv_url := "https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_TargetGroupAttribute.html"

_pf_elbtaiv_keys := {
	"deregistration_delay.timeout_seconds",
	"slow_start.duration_seconds",
	"stickiness.lb_cookie.duration_seconds",
	"stickiness.app_cookie.duration_seconds",
	"target_health_state.unhealthy.draining_interval_seconds",
}

violation contains make_diag_full("pf-elbv2-tg-attr-integer-value", "ERROR", name,
	sprintf("Properties.TargetGroupAttributes.%d.Value", [a.index]),
	sprintf("The value '%s' of '%s' is not a whole number; ModifyTargetGroupAttributes fails with \"The value of '%s' must be a valid integer\"", [a.value, a.key, a.key]),
	"Write the number of seconds as a whole number in a string (\"30\", not \"30.0\" or \"30s\")",
	_pf_elbtaiv_url) if {
	some name in _pf_elb_tgs
	some a in _pf_elb_pairs(name, "TargetGroupAttributes")
	a.key in _pf_elbtaiv_keys
	is_string(a.value)
	regex.match(`[^\s]`, a.value)
	not regex.match(`^\s*[+-]?[0-9]{1,10}\s*$`, a.value)
}
