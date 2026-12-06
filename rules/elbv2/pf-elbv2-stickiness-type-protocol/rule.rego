package cdk_preflight

import rego.v1

_pf_elbstp_url := "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/sticky-sessions.html"

# a set membership, not a function: a list that repeats the key would give a function two outputs
_pf_elbstp_has(name, key, want) if {
	some item in flatten_list(name, "Properties.TargetGroupAttributes")
	entry := item.value
	is_object(entry)
	_pf_oval(entry, "Key") == key
	object.get(entry, "Value", null) == want
}

# Only the two benched pairs are claimed.
_pf_elbstp_bad(name) := ["lb_cookie", "TCP"] if {
	resolve(name, "Properties.Protocol") == "TCP"
	_pf_elbstp_has(name, "stickiness.type", "lb_cookie")
}

_pf_elbstp_bad(name) := ["source_ip", "HTTP"] if {
	resolve(name, "Properties.Protocol") == "HTTP"
	_pf_elbstp_has(name, "stickiness.type", "source_ip")
}

violation contains make_diag_full("pf-elbv2-stickiness-type-protocol", "ERROR", name,
	"Properties.TargetGroupAttributes",
	sprintf("Stickiness type '%s' is not supported for target groups with the %s protocol", [pair[0], pair[1]]),
	"Use source_ip stickiness for TCP target groups and cookie stickiness for HTTP ones",
	_pf_elbstp_url) if {
	some name in resources_of_type("AWS::ElasticLoadBalancingV2::TargetGroup")
	pair := _pf_elbstp_bad(name)
}
