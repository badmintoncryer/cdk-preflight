package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: the third colon-separated segment of the same ARN
# must equal two different literals. Without split() element modelling the
# parts[N] comparisons are dropped and this reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-dead-split-element-conflict", "ERROR", name,
	"Properties.BucketName",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	arn := resolve(name, "Properties.BucketName")
	parts := split(arn, ":")
	parts[2] == "acm"
	parts[2] == "ec2"
}
