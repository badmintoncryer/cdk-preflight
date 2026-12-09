package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: a value extracted through a two-argument
# per-service _lit helper (_pf_docdb_lit, the _pf_lit idiom of another
# service's lib) is required to equal two different literals in one block,
# so it can never fire. Without the generalised _lit modelling the binding
# is dropped and this reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-dead-lit2-conflict", "ERROR", name,
	"Properties.Engine",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::DocDB::DBCluster")
	v := _pf_docdb_lit(name, "Properties.Engine")
	v == "docdb"
	v == "mongodb"
}
