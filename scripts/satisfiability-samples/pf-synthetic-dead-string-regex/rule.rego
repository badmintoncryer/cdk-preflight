package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: the bucket name must consist of digits only
# (regex.match with a fully anchored pattern) and contain a period.
# The two string conditions contradict each other, so the guard can never
# hold. Without regex modelling this reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-dead-string-regex", "ERROR", name,
	"Properties.BucketName",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	b := _pf_s3lib_lit(resolve(name, "Properties.BucketName"))
	regex.match("^[0-9]+$", b)
	contains(b, ".")
}
