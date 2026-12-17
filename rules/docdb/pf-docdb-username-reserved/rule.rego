package cdk_preflight

import rego.v1

# Only the words measured on 2026-12-17 (case-insensitive: "Admin" was rejected too).
# "root" and "b" were accepted; the service publishes no list, so the set stays closed to what was probed.
_pf_docdb_reserved_users := {"admin", "serviceadmin", "rdsadmin", "a"}

violation contains make_diag_full("pf-docdb-username-reserved", "ERROR", name,
	"Properties.MasterUsername",
	sprintf("MasterUsername '%s' is reserved by DocumentDB (\"cannot be used as it is a reserved word used by the engine\")", [u]),
	"Pick another master user name, for example 'docdbadmin'",
	"https://docs.aws.amazon.com/documentdb/latest/developerguide/API_CreateDBCluster.html") if {
	some name in _pf_docdb_clusters
	u := _pf_lit(name, "Properties.MasterUsername")
	is_string(u)
	lower(u) in _pf_docdb_reserved_users
}
