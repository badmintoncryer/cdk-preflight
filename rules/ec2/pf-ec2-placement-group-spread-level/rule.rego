package cdk_preflight

import rego.v1

_pf_ec2pgs_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-placementgroup.html"

# Measured, not transcribed: the API message names *two* strategies, so a
# partition group may carry SpreadLevel even though the survey said spread only.
violation contains make_diag_full("pf-ec2-placement-group-spread-level", "ERROR", name,
	"Properties.SpreadLevel",
	sprintf("SpreadLevel is set with the '%s' strategy (\"spread-level is only available with the 'spread' or 'partition' strategy.\")", [s]),
	"Set Strategy to spread or partition, or drop SpreadLevel",
	_pf_ec2pgs_url) if {
	some name in resources_of_type("AWS::EC2::PlacementGroup")
	not _pf_ec2lib_absent(name, "SpreadLevel")
	s := resolve(name, "Properties.Strategy")
	is_string(s)
	not input.resources[s]
	not s in {"spread", "partition"}
}

# A partition group takes only the rack level: partition + host is refused with
# "The placement strategy is invalid." while partition + rack is created (api and
# bench 2026-12-13 us-east-1, found by the emulator sweep).
violation contains make_diag_full("pf-ec2-placement-group-spread-level", "ERROR", name,
	"Properties.SpreadLevel",
	"SpreadLevel host is set with the 'partition' strategy (\"The placement strategy is invalid.\"); a partition group accepts only rack",
	"Use SpreadLevel rack with a partition group, or the spread strategy for host-level spreading",
	_pf_ec2pgs_url) if {
	some name in resources_of_type("AWS::EC2::PlacementGroup")
	_pf_lit(name, "Properties.Strategy") == "partition"
	_pf_lit(name, "Properties.SpreadLevel") == "host"
}
