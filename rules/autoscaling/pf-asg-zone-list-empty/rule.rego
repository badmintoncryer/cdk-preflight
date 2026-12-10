package cdk_preflight

import rego.v1

# An empty AvailabilityZoneIds is not an omission: CloudFormation sends it, and the API holds
# the list to a minimum length of 1, with or without VPCZoneIdentifier. The schema has no
# minItems. An empty AvailabilityZones is not checked: the handler drops it, and a stack with
# "AvailabilityZones": [] next to VPCZoneIdentifier reached CREATE_COMPLETE (2026-12-10).
# pf-asg-zone-or-subnet-required covers the lists left out.

_pf_asgzle_url := "https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateAutoScalingGroup.html"

violation contains make_diag_full("pf-asg-zone-list-empty", "ERROR", name,
	"Properties.AvailabilityZoneIds",
	"AvailabilityZoneIds is an empty list; the group create fails with \"Value '[]' at 'availabilityZoneIds' failed to satisfy constraint: Member must have length greater than or equal to 1\"",
	"Remove AvailabilityZoneIds, or name at least one zone ID", _pf_asgzle_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	count(_pf_aslib_arr(name, ["AvailabilityZoneIds"])) == 0
}
