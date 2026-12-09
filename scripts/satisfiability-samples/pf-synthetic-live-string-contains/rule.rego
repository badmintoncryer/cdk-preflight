package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: the bucket name must contain ".." and must not
# start with ".". "a..b" satisfies both, so this must stay SAT; it pins
# that modelled contains / negated startswith do not over-constrain.
violation contains make_diag_full("pf-synthetic-live-string-contains", "ERROR", name,
	"Properties.BucketName",
	"synthetic live sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	b := _pf_s3lib_lit(resolve(name, "Properties.BucketName"))
	contains(b, "..")
	not startswith(b, ".")
}
