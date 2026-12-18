package cdk_preflight

import rego.v1

# CreateReplicationSubnetGroup checks the identifier before anything else
# (api-probe 2026-12-18 us-east-1, answered before the dms-vpc-role check):
#   "default" (lower case only; "Default" and "DEFAULT" pass) -> reserved;
#   a character other than ASCII letters, digits, periods, underscores and
#   hyphens, or more than 255 characters -> "Invalid subnet group name";
#   a first character that is not a letter (1abc, -abc, .abc, _abc, 9)
#   -> "The provided subnet group name is invalid".
_pf_dmssgid_lit(name) := v if {
	v := _pf_lit(name, "Properties.ReplicationSubnetGroupIdentifier")
	is_string(v)
}

violation contains make_diag_full("pf-dms-subnet-group-identifier", "ERROR", name,
	"Properties.ReplicationSubnetGroupIdentifier",
	"ReplicationSubnetGroupIdentifier 'default' is reserved; CreateReplicationSubnetGroup fails with \"Subnet group name default is reserved.\"",
	"Pick another name (for example dms-subnets), or leave ReplicationSubnetGroupIdentifier out and let CloudFormation name the group",
	"https://docs.aws.amazon.com/dms/latest/APIReference/API_CreateReplicationSubnetGroup.html") if {
	some name in resources_of_type("AWS::DMS::ReplicationSubnetGroup")
	_pf_dmssgid_lit(name) == "default"
}

violation contains make_diag_full("pf-dms-subnet-group-identifier", "ERROR", name,
	"Properties.ReplicationSubnetGroupIdentifier",
	sprintf("ReplicationSubnetGroupIdentifier '%s' must hold only ASCII letters, digits, periods, underscores and hyphens; CreateReplicationSubnetGroup fails with \"Invalid subnet group name\"", [v]),
	"Replace spaces and other characters with hyphens, or leave ReplicationSubnetGroupIdentifier out and let CloudFormation name the group",
	"https://docs.aws.amazon.com/dms/latest/APIReference/API_CreateReplicationSubnetGroup.html") if {
	some name in resources_of_type("AWS::DMS::ReplicationSubnetGroup")
	v := _pf_dmssgid_lit(name)
	not regex.match(`^[A-Za-z0-9._-]*$`, v)
}

violation contains make_diag_full("pf-dms-subnet-group-identifier", "ERROR", name,
	"Properties.ReplicationSubnetGroupIdentifier",
	sprintf("ReplicationSubnetGroupIdentifier is %d characters long; CreateReplicationSubnetGroup takes at most 255 and fails with \"Invalid subnet group name\"", [count(v)]),
	"Shorten the name to 255 characters or fewer, or leave ReplicationSubnetGroupIdentifier out and let CloudFormation name the group",
	"https://docs.aws.amazon.com/dms/latest/APIReference/API_CreateReplicationSubnetGroup.html") if {
	some name in resources_of_type("AWS::DMS::ReplicationSubnetGroup")
	v := _pf_dmssgid_lit(name)
	count(v) > 255
}

violation contains make_diag_full("pf-dms-subnet-group-identifier", "ERROR", name,
	"Properties.ReplicationSubnetGroupIdentifier",
	sprintf("ReplicationSubnetGroupIdentifier '%s' must begin with a letter; CreateReplicationSubnetGroup fails with \"The provided subnet group name is invalid\"", [v]),
	"Start the name with a letter (for example dms-1 instead of 1-dms)",
	"https://docs.aws.amazon.com/dms/latest/APIReference/API_CreateReplicationSubnetGroup.html") if {
	some name in resources_of_type("AWS::DMS::ReplicationSubnetGroup")
	v := _pf_dmssgid_lit(name)
	regex.match(`^[A-Za-z0-9._-]{1,255}$`, v)
	not regex.match(`^[A-Za-z]`, v)
}
