package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: consistent constraints through an object-form
# getter (_pf_elb_oget): the value equals one literal and differs from
# another, which is satisfiable.
# Expected verdict: SAT (must NOT be flagged dead).
violation contains make_diag_full("pf-synthetic-live-oget-consistent", "ERROR", name,
	"Properties.Protocol",
	"synthetic live sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::ElasticLoadBalancingV2::Listener")
	some l in flatten_list(name, "Properties")
	v := _pf_elb_oget(l.value, "Protocol")
	v == "HTTP"
	v != "HTTPS"
}
