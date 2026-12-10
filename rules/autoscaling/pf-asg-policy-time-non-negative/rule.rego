package cdk_preflight

import rego.v1

# The schema types Cooldown as a string and EstimatedInstanceWarmup as an integer, with no
# minimum; PutScalingPolicy holds both to >= 0. pf-asg-cooldown-non-negative is the same
# floor on the group's Cooldown.

_pf_asgptn_url := "https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_PutScalingPolicy.html"

violation contains make_diag_full("pf-asg-policy-time-non-negative", "ERROR", name,
	"Properties.Cooldown",
	sprintf("Cooldown %v is negative; the policy create fails with \"Value '%v' at 'cooldown' failed to satisfy constraint: Member must have value greater than or equal to 0\"", [n, n]),
	"Use a cooldown of 0 seconds or more", _pf_asgptn_url) if {
	some name in resources_of_type("AWS::AutoScaling::ScalingPolicy")
	n := _pf_aslib_num(name, "Properties.Cooldown")
	n < 0
}

violation contains make_diag_full("pf-asg-policy-time-non-negative", "ERROR", name,
	"Properties.EstimatedInstanceWarmup",
	sprintf("EstimatedInstanceWarmup %v is negative; the policy create fails with \"Value '%v' at 'instanceWarmup' failed to satisfy constraint: Member must have value greater than or equal to 0\"", [n, n]),
	"Use a warm-up of 0 seconds or more", _pf_asgptn_url) if {
	some name in resources_of_type("AWS::AutoScaling::ScalingPolicy")
	n := _pf_aslib_num(name, "Properties.EstimatedInstanceWarmup")
	n < 0
}
