package cdk_preflight

import rego.v1

# InstancesDistribution numbers are plain integers in the schema; the service bounds them.
# pf-asg-ondemand-percentage-max holds the percentage's ceiling (100); this rule holds the
# floors and the Spot pool range.

_pf_asgidr_url := "https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_InstancesDistribution.html"

_pf_asgidr_p := "Properties.MixedInstancesPolicy.InstancesDistribution"

violation contains make_diag_full("pf-asg-instances-distribution-range", "ERROR", name,
	sprintf("%s.OnDemandBaseCapacity", [_pf_asgidr_p]),
	sprintf("OnDemandBaseCapacity %v is negative; the group create fails with \"OnDemandBaseCapacity cannot be less than zero.\"", [n]),
	"Use an On-Demand base capacity of 0 or more", _pf_asgidr_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	n := _pf_aslib_num(name, sprintf("%s.OnDemandBaseCapacity", [_pf_asgidr_p]))
	n < 0
}

violation contains make_diag_full("pf-asg-instances-distribution-range", "ERROR", name,
	sprintf("%s.OnDemandPercentageAboveBaseCapacity", [_pf_asgidr_p]),
	sprintf("OnDemandPercentageAboveBaseCapacity %v is negative; the group create fails with \"Member must have value greater than or equal to 0\"", [n]),
	"Use a percentage between 0 and 100", _pf_asgidr_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	n := _pf_aslib_num(name, sprintf("%s.OnDemandPercentageAboveBaseCapacity", [_pf_asgidr_p]))
	n < 0
}

_pf_asgidr_pools_bad(n) if n < 1

_pf_asgidr_pools_bad(n) if n > 20

violation contains make_diag_full("pf-asg-instances-distribution-range", "ERROR", name,
	sprintf("%s.SpotInstancePools", [_pf_asgidr_p]),
	sprintf("SpotInstancePools %v is outside 1-20; the group create fails with \"The number of SpotInstancePools must be between 1 and 20.\"", [n]),
	"Use 1 to 20 Spot pools", _pf_asgidr_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	n := _pf_aslib_num(name, sprintf("%s.SpotInstancePools", [_pf_asgidr_p]))
	_pf_asgidr_pools_bad(n)
}
