package cdk_preflight

import rego.v1

# A line break followed by more text fails; one trailing line break is
# accepted (real API 2026-12-10), so the check is a CR or LF with a character
# after it. HTTP and WebSocket APIs answer the same.
violation contains make_diag_full("pf-apigwv2-access-log-format-single-line", "ERROR", name,
	"Properties.AccessLogSettings.Format",
	"The access log format spans several lines; the stage create fails with \"Access Log format must be single line\"",
	"Put the whole format on one line (JSON formats too: build the JSON object without line breaks); only one line break at the very end is accepted",
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-logging.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Stage")
	f := _pf_lit(name, "Properties.AccessLogSettings.Format")
	is_string(f)
	regex.match(`[\r\n][^\r\n]`, f)
}
