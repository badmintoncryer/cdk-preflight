package cdk_preflight

import rego.v1

# Measured characters only: the four the service names in its message.
_pf_docdb_pwchars_forbidden := {"/", "@", "\"", " "}

violation contains make_diag_full("pf-docdb-master-password-chars", "ERROR", name,
	"Properties.MasterUserPassword",
	sprintf("MasterUserPassword contains '%s'; DocumentDB rejects it (\"Only printable ASCII characters besides '/', '@', '\"', ' ' may be used.\")", [ch]),
	"Remove '/', '@', double quotes and spaces from the password, or set ManageMasterUserPassword: true and drop MasterUserPassword so Secrets Manager generates one",
	"https://docs.aws.amazon.com/documentdb/latest/developerguide/API_CreateDBCluster.html") if {
	some name in _pf_docdb_clusters
	pw := _pf_lit(name, "Properties.MasterUserPassword")
	is_string(pw)
	some ch in _pf_docdb_pwchars_forbidden
	contains(pw, ch)
}
