package cdk_preflight

import rego.v1

# An Availability Zone name carries its Region as a prefix (us-east-1a, us-east-1-bos-1a).
# The schema takes any string, and CreateAutoScalingGroup refuses a zone of another Region
# with the launch-template wording below. data.cdk_preflight.deploy_region is injected only
# in enforce mode; the rule stays silent otherwise, and on zones it cannot read
# (Fn::GetAZs, Ref).

_pf_asgazr_url := "https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateAutoScalingGroup.html"

violation contains make_diag_full("pf-asg-az-region", "ERROR", name,
	sprintf("Properties.AvailabilityZones.%d", [i]),
	sprintf("Availability Zone %s is not in %s, where the group deploys; the group create fails with \"Invalid availability zone: [%s]\"", [az, reg, az]),
	"Name Availability Zones of the Region the stack deploys into (Fn::GetAZs lists them)", _pf_asgazr_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	reg := data.cdk_preflight.deploy_region
	is_string(reg)
	some i, _ in _pf_aslib_arr(name, ["AvailabilityZones"])
	az := _pf_lit(name, sprintf("Properties.AvailabilityZones.%d", [i]))
	is_string(az)
	regex.match(`^[a-z]{2}(-[a-z]+)+-[0-9]+`, az)
	not startswith(az, reg)
}
