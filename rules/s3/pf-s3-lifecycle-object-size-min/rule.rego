package cdk_preflight

import rego.v1

# The registry schema types ObjectSizeGreaterThan / ObjectSizeLessThan as
# strings with the pattern `[0-9]+`, which is not anchored, so "-1" matches it
# and the bundled engine is silent (measured 2026-12-09). S3 reads both as a
# size in bytes. A fixed API bound, not a quota.
#
# Block 1 (ObjectSizeGreaterThan < 0) came from the AWS Emulator sweep (#503).
# Block 2 (ObjectSizeLessThan < 1) is measured by fail.lt-zero. S3 states the
# ranges as 0..1099511627776000 and 1..1099511627776000. Block 3 checks the upper
# end of ObjectSizeGreaterThan (fail.gt-max); the S3 API accepted an
# ObjectSizeLessThan above it on 2026-12-09, so that end is not checked.

_pf_s3osnn_url := "https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html"

violation contains make_diag_full("pf-s3-lifecycle-object-size-min", "ERROR", name,
	sprintf("Properties.LifecycleConfiguration.Rules.%d.ObjectSizeGreaterThan", [r.index]),
	sprintf("ObjectSizeGreaterThan is %v; S3 rejects a negative object size", [gt]),
	"Use an ObjectSizeGreaterThan of 0 or more (bytes), or omit it",
	_pf_s3osnn_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some r in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	is_object(r.value)
	gt := _pf_onum(r.value, "ObjectSizeGreaterThan")
	gt < 0
}

violation contains make_diag_full("pf-s3-lifecycle-object-size-min", "ERROR", name,
	sprintf("Properties.LifecycleConfiguration.Rules.%d.ObjectSizeLessThan", [r.index]),
	sprintf("ObjectSizeLessThan is %v; S3 rejects a maximum object size that is not greater than 0", [lt]),
	"Use an ObjectSizeLessThan of 1 or more (bytes), or omit it",
	_pf_s3osnn_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some r in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	is_object(r.value)
	lt := _pf_onum(r.value, "ObjectSizeLessThan")
	lt <= 0
}

violation contains make_diag_full("pf-s3-lifecycle-object-size-min", "ERROR", name,
	sprintf("Properties.LifecycleConfiguration.Rules.%d.ObjectSizeGreaterThan", [r.index]),
	sprintf("ObjectSizeGreaterThan is %v; S3 accepts at most 1099511627776000 bytes", [gt]),
	"Use an ObjectSizeGreaterThan of at most 1099511627776000 (bytes), or omit it",
	_pf_s3osnn_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some r in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	is_object(r.value)
	gt := _pf_onum(r.value, "ObjectSizeGreaterThan")
	gt > 1099511627776000
}
