package cdk_preflight

import rego.v1

# The directory-bucket twin of pf-s3-lifecycle-expiration-positive: the
# AWS::S3Express::DirectoryBucket schema types ExpirationInDays as a bare
# integer with no minimum, and the engine is silent on 0. Found by the AWS
# Emulator sweep (#503).
violation contains make_diag_full("pf-s3express-lifecycle-expiration-positive", "ERROR", name,
	sprintf("Properties.LifecycleConfiguration.Rules.%d.ExpirationInDays", [r.index]),
	sprintf("ExpirationInDays is %v; S3 rejects the rule with \"'Days' for Expiration action must be a positive integer\"", [d]),
	"Use an ExpirationInDays of 1 or more",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3express-directorybucket-rule.html") if {
	some name in resources_of_type("AWS::S3Express::DirectoryBucket")
	# Measured on an Availability Zone bucket only; Local Zone buckets are left alone.
	_pf_s3xep_az(name)
	some r in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	is_object(r.value)
	d := _pf_onum(r.value, "ExpirationInDays")
	d <= 0
}

_pf_s3xep_az(name) if {
	_pf_lit(name, "Properties.DataRedundancy") == "SingleAvailabilityZone"
}
