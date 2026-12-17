package cdk_preflight

import rego.v1

# The API reference says 8 to 100 characters; the service rejects 100 (measured 2026-12-17).
violation contains make_diag_full("pf-docdb-master-password-max-length", "ERROR", name,
	"Properties.MasterUserPassword",
	sprintf("MasterUserPassword is %v characters; DocumentDB accepts at most 99 (\"is not a valid password because it is longer than 99 characters\")", [count(pw)]),
	"Shorten the password to 99 characters or fewer (the documented 100 is rejected), or set ManageMasterUserPassword: true and drop MasterUserPassword",
	"https://docs.aws.amazon.com/documentdb/latest/developerguide/API_CreateDBCluster.html") if {
	some name in _pf_docdb_clusters
	pw := _pf_lit(name, "Properties.MasterUserPassword")
	is_string(pw)
	count(pw) > 99
}
