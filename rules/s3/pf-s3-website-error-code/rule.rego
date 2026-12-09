package cdk_preflight

import rego.v1

# PutBucketWebsite accepts exactly 400-417 and 500-505 as HttpErrorCodeReturnedEquals
# (measured 2026-12-09 us-east-1, every value 400-599 sent to the API). Its error says
# "Valid codes are 4XX or 5XX", but 418-499 and 506-599 are rejected with the same text.
# The rule checks both ends and the gap between the two blocks. It reads the value as a
# number: "0404" (accepted by S3) and an integer in the template read as 404.
# Not a quota: the error is InvalidRequest and S3 has no Service Quotas entry for it.

_pf_s3werrc_fix := "Use an HTTP error code from 400-417 or 500-505 as HttpErrorCodeReturnedEquals"

_pf_s3werrc_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-routingrulecondition.html"

_pf_s3werrc_code(name) := {[r.index, n] |
	some r in flatten_list(name, "Properties.WebsiteConfiguration.RoutingRules")
	is_object(r.value)
	n := _pf_onum(object.get(r.value, "RoutingRuleCondition", {}), "HttpErrorCodeReturnedEquals")
}

violation contains make_diag_full("pf-s3-website-error-code", "ERROR", name,
	sprintf("Properties.WebsiteConfiguration.RoutingRules.%d.RoutingRuleCondition.HttpErrorCodeReturnedEquals", [c[0]]),
	sprintf("HttpErrorCodeReturnedEquals %v is below 400; S3 accepts only 400-417 and 500-505", [c[1]]),
	_pf_s3werrc_fix, _pf_s3werrc_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_s3werrc_code(name)
	c[1] < 400
}

violation contains make_diag_full("pf-s3-website-error-code", "ERROR", name,
	sprintf("Properties.WebsiteConfiguration.RoutingRules.%d.RoutingRuleCondition.HttpErrorCodeReturnedEquals", [c[0]]),
	sprintf("HttpErrorCodeReturnedEquals %v is between 418 and 499; S3 accepts only 400-417 and 500-505", [c[1]]),
	_pf_s3werrc_fix, _pf_s3werrc_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_s3werrc_code(name)
	c[1] > 417
	c[1] < 500
}

violation contains make_diag_full("pf-s3-website-error-code", "ERROR", name,
	sprintf("Properties.WebsiteConfiguration.RoutingRules.%d.RoutingRuleCondition.HttpErrorCodeReturnedEquals", [c[0]]),
	sprintf("HttpErrorCodeReturnedEquals %v is above 505; S3 accepts only 400-417 and 500-505", [c[1]]),
	_pf_s3werrc_fix, _pf_s3werrc_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_s3werrc_code(name)
	c[1] > 505
}
