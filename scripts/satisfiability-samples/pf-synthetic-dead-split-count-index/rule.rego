package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: parts[1] can only be read when the split has at
# least two elements, but count(parts) == 1 forbids that. Without the
# count/decomposition link this reads UNKNOWN (or SAT).
violation contains make_diag_full("pf-synthetic-dead-split-count-index", "ERROR", name,
	"Properties.BucketName",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := resolve(name, "Properties.BucketName")
	parts := split(v, ":")
	count(parts) == 1
	parts[1] == "x"
}
