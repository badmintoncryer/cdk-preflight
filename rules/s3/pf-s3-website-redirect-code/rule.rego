package cdk_preflight

import rego.v1

# PutBucketWebsite accepts exactly 301, 302, 303, 304, 305, 307 and 308 as a redirect code
# (measured 2026-12-09 us-east-1, every value 300-399 sent to the API). Its error says
# "Valid codes are 3XX except 300", but 306 and 309-399 are rejected with the same text.
# The rule checks the two ends of that set and the one hole inside it; it reads the value
# as a number, so "0301" (which S3 accepts) and an integer in the template read as 301.
# Not a quota: the error is InvalidRequest and S3 has no Service Quotas entry for it.

_pf_s3wredc_fix := "Use 301, 302, 303, 304, 305, 307 or 308 as HttpRedirectCode"

_pf_s3wredc_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-redirectrule.html"

_pf_s3wredc_code(name) := {[r.index, n] |
	some r in flatten_list(name, "Properties.WebsiteConfiguration.RoutingRules")
	is_object(r.value)
	n := _pf_onum(object.get(r.value, "RedirectRule", {}), "HttpRedirectCode")
}

violation contains make_diag_full("pf-s3-website-redirect-code", "ERROR", name,
	sprintf("Properties.WebsiteConfiguration.RoutingRules.%d.RedirectRule.HttpRedirectCode", [c[0]]),
	sprintf("HttpRedirectCode %v is below 301; S3 accepts only 301-305, 307 and 308", [c[1]]),
	_pf_s3wredc_fix, _pf_s3wredc_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_s3wredc_code(name)
	c[1] < 301
}

violation contains make_diag_full("pf-s3-website-redirect-code", "ERROR", name,
	sprintf("Properties.WebsiteConfiguration.RoutingRules.%d.RedirectRule.HttpRedirectCode", [c[0]]),
	sprintf("HttpRedirectCode %v is above 308; S3 accepts only 301-305, 307 and 308", [c[1]]),
	_pf_s3wredc_fix, _pf_s3wredc_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_s3wredc_code(name)
	c[1] > 308
}

violation contains make_diag_full("pf-s3-website-redirect-code", "ERROR", name,
	sprintf("Properties.WebsiteConfiguration.RoutingRules.%d.RedirectRule.HttpRedirectCode", [c[0]]),
	"HttpRedirectCode 306 is not a redirect code S3 accepts; use 301-305, 307 or 308",
	_pf_s3wredc_fix, _pf_s3wredc_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_s3wredc_code(name)
	c[1] == 306
}
