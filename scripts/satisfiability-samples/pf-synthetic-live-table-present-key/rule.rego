package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: finite-table index with a present key.
_pf_syn_table2 := {"a": "x"}

violation contains make_diag_full("pf-synthetic-live-table-present-key", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := _pf_syn_table2["a"]
	v == "x"
}
