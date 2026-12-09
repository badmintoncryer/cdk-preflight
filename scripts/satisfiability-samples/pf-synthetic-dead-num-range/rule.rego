package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: a numeric read through _pf_num must be both
# below 5 and above 10 in one block, so it can never fire.
# Without _pf_num modelling the binding is dropped and this reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-dead-num-range", "ERROR", name,
	"Properties.Timeout",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::Batch::JobDefinition")
	n := _pf_num(name, "Properties.Timeout")
	n < 5
	n > 10
}
