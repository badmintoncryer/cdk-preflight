package cdk_preflight

import rego.v1

# マッピングの関数はスタックと同じリージョンにしか置けない（関数 ARN のリージョンを読む）。
_pf_lefr_fix := "Map a function in the stack's own region"

_pf_lefr_url := "https://docs.aws.amazon.com/lambda/latest/api/API_CreateEventSourceMapping.html"

violation contains make_diag_full("pf-lambda-esm-function-region", "ERROR", name,
	"Properties.FunctionName",
	sprintf("function region '%v' is not the deploy region '%v'; CreateEventSourceMapping answers \"Functions from '%v' are not reachable in this region\"", [parts[3], region, parts[3]]),
	_pf_lefr_fix, _pf_lefr_url) if {
	region := data.cdk_preflight.deploy_region
	some name in _pf_lam_esm
	parts := _pf_lam_arn(_pf_lit(name, "Properties.FunctionName"))
	parts[2] == "lambda"
	parts[3] != region
}
