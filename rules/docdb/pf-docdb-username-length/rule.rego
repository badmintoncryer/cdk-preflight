package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-docdb-username-length", "ERROR", name,
	"Properties.MasterUsername",
	sprintf("MasterUsername is %v characters; DocumentDB accepts at most 63 (\"Invalid master user name\")", [count(u)]),
	"Shorten the master user name to 63 characters or fewer",
	"https://docs.aws.amazon.com/documentdb/latest/developerguide/API_CreateDBCluster.html") if {
	some name in _pf_docdb_clusters
	u := _pf_lit(name, "Properties.MasterUsername")
	is_string(u)
	count(u) > 63
}
