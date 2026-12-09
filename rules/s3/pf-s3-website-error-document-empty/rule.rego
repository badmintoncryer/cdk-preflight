package cdk_preflight

import rego.v1

# PutBucketWebsite rejects ErrorDocument "" with "The ErrorDocument Key is not well formed"
# (measured 2026-12-09 us-east-1). Keys with slashes, a leading slash or a single blank
# are accepted, so only the empty string is judged.

violation contains make_diag_full("pf-s3-website-error-document-empty", "ERROR", name,
	"Properties.WebsiteConfiguration.ErrorDocument",
	"ErrorDocument is an empty string; S3 rejects it as not well formed",
	"Remove ErrorDocument or set it to an object key such as error.html",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-websiteconfiguration.html") if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_lit(name, "Properties.WebsiteConfiguration.ErrorDocument") == ""
}
