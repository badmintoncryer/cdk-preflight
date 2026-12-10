package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: predicate helper and violation agree.
_pf_syn_is(name) if {
	resolve(name, "Properties.BucketName") == "aaa"
}

violation contains make_diag_full("pf-synthetic-live-helper-predicate", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_syn_is(name)
	resolve(name, "Properties.BucketName") == "aaa"
}
