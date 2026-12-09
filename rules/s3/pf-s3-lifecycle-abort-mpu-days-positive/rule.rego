package cdk_preflight

import rego.v1

# The registry schema gives AbortIncompleteMultipartUpload.DaysAfterInitiation
# `minimum: 0`, so the bundled engine blocks negatives (F3034) but lets 0
# through. S3 itself wants at least one day, like ExpirationInDays
# (pf-s3-lifecycle-expiration-positive). A fixed API bound, not a quota.
violation contains make_diag_full("pf-s3-lifecycle-abort-mpu-days-positive", "ERROR", name,
	sprintf("Properties.LifecycleConfiguration.Rules.%d.AbortIncompleteMultipartUpload.DaysAfterInitiation", [r.index]),
	sprintf("AbortIncompleteMultipartUpload.DaysAfterInitiation is %v; S3 rejects the lifecycle configuration because the days for the AbortIncompleteMultipartUpload action must be a positive integer", [d]),
	"Use a DaysAfterInitiation of 1 or more",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-abortincompletemultipartupload.html") if {
	some name in resources_of_type("AWS::S3::Bucket")
	some r in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	is_object(r.value)
	d := _pf_onum(_pf_oval(r.value, "AbortIncompleteMultipartUpload"), "DaysAfterInitiation")
	d < 1
}
