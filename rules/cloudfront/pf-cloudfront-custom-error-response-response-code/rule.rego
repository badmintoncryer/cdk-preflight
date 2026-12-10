package cdk_preflight

import rego.v1

# CloudFront が CustomErrorResponses の ResponseCode として返せるのは決まったコードだけ。CreateDistribution は
# 100、206、401、599 も「The parameter ResponseCode is invalid.」で断る（2026-12-10 実測）。ErrorCode の集合
# （pf-cloudfront-custom-error-response-code）に 200 を足したもの。HTTP の状態コードは増えない集合なので ERROR。
_pf_cf_custom_error_response_response_code_fix := "Set ResponseCode to 200, 400, 403, 404, 405, 414, 416, 500, 501, 502, 503 or 504 (an SPA that serves index.html for missing paths uses 200), or leave ResponseCode and ResponsePagePath out to pass the origin's status through"

_pf_cf_custom_error_response_response_code_url := "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/GeneratingCustomErrorResponses.html"

violation contains make_diag_full("pf-cloudfront-custom-error-response-response-code", "ERROR", name, sprintf("Properties.DistributionConfig.CustomErrorResponses.%d.ResponseCode", [it.index]),
	sprintf("ResponseCode %v is not a status code CloudFront can return with a custom error page", [c]),
	_pf_cf_custom_error_response_response_code_fix, _pf_cf_custom_error_response_response_code_url) if {
	some name in resources_of_type("AWS::CloudFront::Distribution")
	some it in flatten_list(name, "Properties.DistributionConfig.CustomErrorResponses")
	is_object(it.value)
	c := _pf_onum(it.value, "ResponseCode")
	not c in {200, 400, 403, 404, 405, 414, 416, 500, 501, 502, 503, 504}
}
