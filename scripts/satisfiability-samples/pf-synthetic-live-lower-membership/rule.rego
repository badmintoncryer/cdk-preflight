package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: the pf-s3-notification-filter-rule-name shape.
# A name like "other" lowercases to itself and is neither "prefix" nor
# "suffix", so this must stay SAT. Without lower() modelling the negated
# membership is dropped and this reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-live-lower-membership", "ERROR", name,
	"Properties.BucketName",
	"synthetic live sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	n := _pf_s3lib_lit(resolve(name, "Properties.BucketName"))
	not lower(n) in {"prefix", "suffix"}
}
