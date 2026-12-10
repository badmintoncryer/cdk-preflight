package cdk_preflight

import rego.v1

# CreateFunction は空の FunctionCode を「Member must have length greater than or equal to 1」で断る
# （2026-12-10 実測）。
_pf_cf_function_code_empty_fix := "Put the function's JavaScript in FunctionCode (at least a handler: function handler(event) { return event.request; }); with CDK, cloudfront.FunctionCode.fromInline or fromFile"

_pf_cf_function_code_empty_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-cloudfront-function.html"

violation contains make_diag_full("pf-cloudfront-function-code-empty", "ERROR", name, "Properties.FunctionCode",
	"FunctionCode is empty",
	_pf_cf_function_code_empty_fix, _pf_cf_function_code_empty_url) if {
	some name in resources_of_type("AWS::CloudFront::Function")
	_pf_lit(name, "Properties.FunctionCode") == ""
}
