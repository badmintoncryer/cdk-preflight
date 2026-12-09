package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: a value extracted through _pf_s3lib_lit must start
# with "amzn-s3-demo-" and simultaneously NOT start with "amzn-". No string
# satisfies both, so the guard can never hold. Without string-predicate
# modelling the startswith lines are dropped and this reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-dead-string-prefix", "ERROR", name,
	"Properties.BucketName",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	b := _pf_s3lib_lit(resolve(name, "Properties.BucketName"))
	startswith(b, "amzn-s3-demo-")
	not startswith(b, "amzn-")
}
