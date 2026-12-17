package cdk_preflight

import rego.v1

# The registry schema's pattern [a-zA-Z][0-9a-zA-Z-:._ ]* is unanchored, so a name such as
# "1a" passes it and fails in CreateDBSubnetGroup. Claim scope: the first character only.
violation contains make_diag_full("pf-docdb-subnet-group-name-first-letter", "ERROR", name,
	"Properties.DBSubnetGroupName",
	sprintf("DBSubnetGroupName '%s' does not start with a letter; DocumentDB rejects it (\"Invalid subnet group name\")", [n]),
	"Start the subnet group name with a letter, or omit DBSubnetGroupName so CloudFormation generates one",
	"https://docs.aws.amazon.com/documentdb/latest/developerguide/API_CreateDBSubnetGroup.html") if {
	some name in resources_of_type("AWS::DocDB::DBSubnetGroup")
	n := _pf_lit(name, "Properties.DBSubnetGroupName")
	is_string(n)
	n != ""
	not regex.match(`^[A-Za-z]`, n)
}
