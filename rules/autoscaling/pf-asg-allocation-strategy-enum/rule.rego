package cdk_preflight

import rego.v1

# Both allocation strategies are open strings in the schema (the values are only in the
# description, so the bare engine has no enum: no W3030, measured 2026-12-10). The Spot list
# grew in 2022 (price-capacity-optimized), so both blocks are WARN: a value AWS adds later
# must not fail synth.

_pf_asgase_url := "https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_InstancesDistribution.html"

_pf_asgase_ondemand := {"prioritized", "lowest-price"}

_pf_asgase_spot := {"lowest-price", "capacity-optimized", "capacity-optimized-prioritized", "price-capacity-optimized"}

violation contains make_diag_full("pf-asg-allocation-strategy-enum", "WARN", name,
	"Properties.MixedInstancesPolicy.InstancesDistribution.OnDemandAllocationStrategy",
	sprintf("OnDemandAllocationStrategy '%s' is not prioritized or lowest-price; the group create fails with \"OnDemandAllocationStrategy is not valid. Valid options are: [prioritized, lowest-price].\"", [v]),
	"Use prioritized or lowest-price", _pf_asgase_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	v := _pf_lit(name, "Properties.MixedInstancesPolicy.InstancesDistribution.OnDemandAllocationStrategy")
	is_string(v)
	not v in _pf_asgase_ondemand
}

violation contains make_diag_full("pf-asg-allocation-strategy-enum", "WARN", name,
	"Properties.MixedInstancesPolicy.InstancesDistribution.SpotAllocationStrategy",
	sprintf("SpotAllocationStrategy '%s' is not a Spot allocation strategy; the group create fails with \"SpotAllocationStrategy is not valid. Valid options are: [lowest-price, capacity-optimized, capacity-optimized-prioritized, price-capacity-optimized].\"", [v]),
	"Use lowest-price, capacity-optimized, capacity-optimized-prioritized or price-capacity-optimized", _pf_asgase_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	v := _pf_lit(name, "Properties.MixedInstancesPolicy.InstancesDistribution.SpotAllocationStrategy")
	is_string(v)
	not v in _pf_asgase_spot
}
