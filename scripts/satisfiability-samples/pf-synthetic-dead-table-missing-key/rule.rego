package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: finite-table index with a literal key the
# table does not carry; the binding is undefined.
_pf_syn_table2 := {"a": "x"}

violation contains make_diag_full("pf-synthetic-dead-table-missing-key", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := _pf_syn_table2["zzz"]
	v == "x"
}
