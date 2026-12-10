package cdk_preflight

import rego.v1

# Real API 2026-12-10 on an HTTP API: "GET /{proxy+}/a", "GET /{a+}/{b+}" and
# "GET /{proxy+}/" fail; "GET /a/{proxy+}" and "ANY /{proxy+}" are accepted.
# WebSocket route keys are free text, so only routes of an HTTP API are judged.
violation contains make_diag_full("pf-apigwv2-route-key-greedy-last", "ERROR", name,
	"Properties.RouteKey",
	sprintf("RouteKey '%s' has a greedy path variable ({name+}) before the end of the path; the route create fails with \"Greedy variables may only be in last position of route key\"", [rk]),
	"Make the greedy variable the last path segment (GET /a/{proxy+}), or use a plain variable ({id}) for a segment that has more path after it",
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-routes.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Route")
	_pf_agvgrl_http(name)
	rk := _pf_lit(name, "Properties.RouteKey")
	is_string(rk)
	regex.match(`\+\}.`, rk)
}

_pf_agvgrl_http(name) if {
	api := resolve(name, "Properties.ApiId")
	api in resources_of_type("AWS::ApiGatewayV2::Api")
	_pf_lit(api, "Properties.ProtocolType") == "HTTP"
}
