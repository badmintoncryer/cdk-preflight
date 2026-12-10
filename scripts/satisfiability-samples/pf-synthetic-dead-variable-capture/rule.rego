package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: helper requires BucketName == "aaa" while
# the violation requires the helper result == "bbb".
_pf_syn_cap(name) := v if {
	v := resolve(name, "Properties.BucketName")
	v == "aaa"
}

violation contains make_diag_full("pf-synthetic-dead-variable-capture", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	u := _pf_syn_cap(name)
	u == "bbb"
}
