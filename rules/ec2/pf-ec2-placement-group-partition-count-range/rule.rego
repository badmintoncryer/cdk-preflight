package cdk_preflight

import rego.v1

# Found by the emulator sweep (2026-12-13). pf-ec2-placement-group-partition-count judges
# PartitionCount under another strategy; this rule judges its range.
_pf_ec2pgr_out(n) if n < 1

_pf_ec2pgr_out(n) if n > 7

violation contains make_diag_full("pf-ec2-placement-group-partition-count-range", "ERROR", name,
	"Properties.PartitionCount",
	sprintf("PartitionCount is %v (\"Invalid value '%v' for partition-count, the value must be between 1 and 7.\")", [n, n]),
	"Use 1 to 7 partitions",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-placementgroup.html") if {
	some name in resources_of_type("AWS::EC2::PlacementGroup")
	n := _pf_lit(name, "Properties.PartitionCount")
	is_number(n)
	_pf_ec2pgr_out(n)
}
