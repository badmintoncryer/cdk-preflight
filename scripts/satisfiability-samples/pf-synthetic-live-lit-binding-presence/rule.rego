package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: v := resolve(...) with a consistent value.

violation contains make_diag_full("pf-synthetic-live-lit-binding-presence", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := resolve(name, "Properties.BucketName")
	v == "aaa"
}
