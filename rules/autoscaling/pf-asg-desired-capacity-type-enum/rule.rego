package cdk_preflight

import rego.v1

# The schema leaves DesiredCapacityType an open string and states the three values only in
# its description, so the bare engine has no enum to check (no W3030, measured 2026-12-10).

_pf_asgdcte_url := "https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateAutoScalingGroup.html"

_pf_asgdcte_ok := {"units", "vcpu", "memory-mib"}

violation contains make_diag_full("pf-asg-desired-capacity-type-enum", "ERROR", name,
	"Properties.DesiredCapacityType",
	sprintf("DesiredCapacityType '%s' is not units, vcpu or memory-mib; the group create fails with \"Invalid DesiredCapacityType value '%s', it should be one of vcpu, memory-mib, units\"", [v, v]),
	"Use units, vcpu or memory-mib (lower case)", _pf_asgdcte_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	v := _pf_lit(name, "Properties.DesiredCapacityType")
	is_string(v)
	not v in _pf_asgdcte_ok
}
