package cdk_preflight

import rego.v1

_pf_mdbid_url := "https://docs.aws.amazon.com/memorydb/latest/APIReference/API_CreateCluster.html"

_pf_mdbid_fix := "Start the name with a letter, use letters, digits and single hyphens, and do not end with a hyphen; cluster, user and ACL names stay within 40 characters, parameter and subnet group names within 255"

# [type, property, length cap (0 = the call does not check the length)]
# Cluster.ACLName only names an ACL, but CreateCluster checks its shape before it looks the ACL up
# (a 41 character name comes back as ACLNotFoundFault, so no cap there; api 2026-12-17).
_pf_mdbid_table := [
	["AWS::MemoryDB::Cluster", "ClusterName", 40],
	["AWS::MemoryDB::User", "UserName", 40],
	["AWS::MemoryDB::ACL", "ACLName", 40],
	["AWS::MemoryDB::ParameterGroup", "ParameterGroupName", 255],
	["AWS::MemoryDB::SubnetGroup", "SubnetGroupName", 255],
	["AWS::MemoryDB::Cluster", "ACLName", 0],
]

violation contains make_diag_full("pf-memorydb-identifier", "ERROR", name,
	sprintf("Properties.%s", [key]),
	sprintf("%s '%s' is not a valid identifier; the create call fails with \"Identifiers must begin with a letter; must contain only ASCII letters, digits, and hyphens; and must not end with a hyphen or contain two consecutive hyphens.\"", [key, v]),
	_pf_mdbid_fix, _pf_mdbid_url) if {
	some [t, key, _] in _pf_mdbid_table
	some name in resources_of_type(t)
	v := _pf_lit(name, sprintf("Properties.%s", [key]))
	is_string(v)
	not _pf_cachelib_identifier_ok(v)
}

violation contains make_diag_full("pf-memorydb-identifier", "ERROR", name,
	sprintf("Properties.%s", [key]),
	sprintf("%s '%s' is %d characters; the create call caps it at %d", [key, v, count(v), cap]),
	_pf_mdbid_fix, _pf_mdbid_url) if {
	some [t, key, cap] in _pf_mdbid_table
	cap > 0
	some name in resources_of_type(t)
	v := _pf_lit(name, sprintf("Properties.%s", [key]))
	is_string(v)
	count(v) > cap
}
