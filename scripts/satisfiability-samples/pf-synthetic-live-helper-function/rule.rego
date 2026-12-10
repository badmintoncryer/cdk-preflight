package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: value-function helper, one consistent literal.
_pf_syn_v(name) := v if {
	v := resolve(name, "Properties.BucketName")
}

violation contains make_diag_full("pf-synthetic-live-helper-function", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := _pf_syn_v(name)
	v == "aaa"
}
