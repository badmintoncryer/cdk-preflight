package cdk_preflight

import rego.v1

# The limit is the API's own validation (BadRequestException naming the
# format), not a quota. HTTP and WebSocket APIs answer the same (real API 2026-12-10).
violation contains make_diag_full("pf-apigwv2-access-log-format-length", "ERROR", name,
	"Properties.AccessLogSettings.Format",
	sprintf("The access log format is %d characters; the stage create fails with \"Access log format must be less than or equal to 3000 characters\"", [count(f)]),
	"Shorten the format to 3,000 characters or fewer: log fewer $context variables, use short JSON keys, and drop padding; the limit cannot be raised",
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-logging.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Stage")
	f := _pf_lit(name, "Properties.AccessLogSettings.Format")
	is_string(f)
	count(f) > 3000
}
