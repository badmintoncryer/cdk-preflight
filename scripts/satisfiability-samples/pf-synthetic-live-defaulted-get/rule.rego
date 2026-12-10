package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: object.get with default "aaa" can equal
# "aaa" via the absent branch.

violation contains make_diag_full("pf-synthetic-live-defaulted-get", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	object.get(input.resources[name].properties, "BucketName", "aaa") == "aaa"
}
