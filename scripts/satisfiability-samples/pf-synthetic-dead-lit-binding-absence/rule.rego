package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: v := resolve(...) implies BucketName is
# present, contradicting the absence check.

violation contains make_diag_full("pf-synthetic-dead-lit-binding-absence", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := resolve(name, "Properties.BucketName")
	object.get(input.resources[name].properties, "BucketName", "__pf_absent") == "__pf_absent"
}
