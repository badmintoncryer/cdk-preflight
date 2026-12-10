package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: predicate helper requires BucketName == "aaa"
# while the violation requires "bbb".
_pf_syn_is(name) if {
	resolve(name, "Properties.BucketName") == "aaa"
}

violation contains make_diag_full("pf-synthetic-dead-helper-predicate", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_syn_is(name)
	resolve(name, "Properties.BucketName") == "bbb"
}
