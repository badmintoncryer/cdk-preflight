package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: lower() of the same value must equal two
# different literals. Without lower() modelling both lines are dropped
# and this reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-dead-lower-conflict", "ERROR", name,
	"Properties.BucketName",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	n := _pf_s3lib_lit(resolve(name, "Properties.BucketName"))
	lower(n) == "abc"
	lower(n) == "abd"
}
