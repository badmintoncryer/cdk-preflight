package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: defaulted value must equal both "aaa" and
# "bbb"; neither the present value nor the default can do both.

violation contains make_diag_full("pf-synthetic-dead-defaulted-get", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	object.get(input.resources[name].properties, "BucketName", "aaa") == "aaa"
	object.get(input.resources[name].properties, "BucketName", "aaa") == "bbb"
}
