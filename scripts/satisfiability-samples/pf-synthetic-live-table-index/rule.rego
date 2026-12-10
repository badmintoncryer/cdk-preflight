package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: table value can equal "x" (key "a").
_pf_syn_table := {"a": "x", "b": "y"}

violation contains make_diag_full("pf-synthetic-live-table-index", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	k := resolve(name, "Properties.BucketName")
	v := _pf_syn_table[k]
	v == "x"
}
