package cdk_preflight

import rego.v1

# Measured 2026-12-17: '-' is rejected, '_' is accepted although the API reference says
# letters or numbers only. A leading digit is pf-docdb-username-first-char-letter.
violation contains make_diag_full("pf-docdb-username-chars", "ERROR", name,
	"Properties.MasterUsername",
	sprintf("MasterUsername '%s' contains a character other than letters, digits and '_'; DocumentDB rejects it (\"Invalid master user name\")", [u]),
	"Use only letters, digits and underscores in the master user name (for example replace '-' with '_')",
	"https://docs.aws.amazon.com/documentdb/latest/developerguide/API_CreateDBCluster.html") if {
	some name in _pf_docdb_clusters
	u := _pf_lit(name, "Properties.MasterUsername")
	is_string(u)
	u != ""
	not regex.match(`^[A-Za-z0-9_]+$`, u)
}
