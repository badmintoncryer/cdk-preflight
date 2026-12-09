package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: a value read through an object-form getter
# (_pf_batch_oget, the per-service _pf_oval idiom) is required to equal two
# different literals in one block, so the guard can never hold.
# Without oget modelling the binding is dropped and this reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-dead-oget-conflict", "ERROR", name,
	"Properties.JobDefinition",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::Batch::JobDefinition")
	some j in flatten_list(name, "Properties.JobDefinition")
	v := _pf_batch_oget(j.value, "Type")
	v == "container"
	v == "multinode"
}
