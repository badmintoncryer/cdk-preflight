package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: "arn:aws:acm:eu-west-1:123456789012:certificate/x"
# has six colon-separated parts, part 2 is "acm" and part 3 is not
# "us-east-1", so this must stay SAT; it pins that the split decomposition
# (including the count link) does not over-constrain.
violation contains make_diag_full("pf-synthetic-live-split-element", "ERROR", name,
	"Properties.BucketName",
	"synthetic live sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	arn := resolve(name, "Properties.BucketName")
	parts := split(arn, ":")
	count(parts) >= 6
	parts[2] == "acm"
	parts[3] != "us-east-1"
}
