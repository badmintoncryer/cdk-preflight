package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: a value read through a resource-form getter
# (_pf_rds_get(name, "K") = Properties.K of the named resource) is required
# to equal two different literals in one block, so it can never fire.
# Without resource-form get modelling the binding is dropped and this
# reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-dead-rget-conflict", "ERROR", name,
	"Properties.Engine",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::RDS::DBInstance")
	v := _pf_rds_get(name, "Engine")
	v == "mysql"
	v == "postgres"
}
