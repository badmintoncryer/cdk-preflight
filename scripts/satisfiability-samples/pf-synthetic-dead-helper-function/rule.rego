package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: a value-function helper returns the same
# property, which must equal two different literals.
_pf_syn_v(name) := v if {
	v := resolve(name, "Properties.BucketName")
}

violation contains make_diag_full("pf-synthetic-dead-helper-function", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := _pf_syn_v(name)
	v == "aaa"
	v == "bbb"
}
