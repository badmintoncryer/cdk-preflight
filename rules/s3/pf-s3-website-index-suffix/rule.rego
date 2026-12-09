package cdk_preflight

import rego.v1

# PutBucketWebsite rejects an IndexDocument suffix that is empty or contains a slash
# ("a/index.html", "/index.html", "index.html/") with "The IndexDocument Suffix is not
# well formed" (measured 2026-12-09 us-east-1). A blank " " is accepted, so only "" counts.

_pf_s3widx_fix := "Set IndexDocument to a file name such as index.html, without any slash"

_pf_s3widx_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-websiteconfiguration.html"

violation contains make_diag_full("pf-s3-website-index-suffix", "ERROR", name,
	"Properties.WebsiteConfiguration.IndexDocument",
	sprintf("IndexDocument '%s' contains a slash; S3 takes it as a suffix appended to folder requests and rejects it", [v]),
	_pf_s3widx_fix, _pf_s3widx_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := _pf_lit(name, "Properties.WebsiteConfiguration.IndexDocument")
	is_string(v)
	contains(v, "/")
}

violation contains make_diag_full("pf-s3-website-index-suffix", "ERROR", name,
	"Properties.WebsiteConfiguration.IndexDocument",
	"IndexDocument is an empty string; S3 rejects it as not well formed",
	_pf_s3widx_fix, _pf_s3widx_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := _pf_lit(name, "Properties.WebsiteConfiguration.IndexDocument")
	v == ""
}
