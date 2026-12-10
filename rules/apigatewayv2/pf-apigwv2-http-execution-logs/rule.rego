package cdk_preflight

import rego.v1

# HTTP APIs have access logs only. Any LoggingLevel (INFO, ERROR and OFF
# alike) and DataTraceEnabled: true fail, in DefaultRouteSettings and in a
# route's RouteSettings; DataTraceEnabled: false and DetailedMetricsEnabled
# are accepted (real API 2026-12-10).
_pf_agvhel_settings(name) := s if {
	s := resolve(name, "Properties.DefaultRouteSettings")
	is_object(s)
}

_pf_agvhel_settings(name) := s if {
	rs := resolve(name, "Properties.RouteSettings")
	is_object(rs)
	some _, s in rs
	is_object(s)
}

violation contains make_diag_full("pf-apigwv2-http-execution-logs", "ERROR", name,
	"Properties.DefaultRouteSettings.LoggingLevel",
	"A LoggingLevel is set on a stage of an HTTP API; the stage create fails with \"Execution logs are not supported on protocolType HTTP\"",
	"Remove LoggingLevel (OFF included) from DefaultRouteSettings and RouteSettings; HTTP APIs log through AccessLogSettings only",
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-logging.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Stage")
	_pf_agvhel_http(name)
	s := _pf_agvhel_settings(name)
	v := _pf_oval(s, "LoggingLevel")
	v != null
}

violation contains make_diag_full("pf-apigwv2-http-execution-logs", "ERROR", name,
	"Properties.DefaultRouteSettings.DataTraceEnabled",
	"DataTraceEnabled is true on a stage of an HTTP API; the stage create fails with \"Execution logs are not supported on protocolType HTTP\"",
	"Remove DataTraceEnabled (or set it to false); HTTP APIs log through AccessLogSettings only",
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-logging.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Stage")
	_pf_agvhel_http(name)
	s := _pf_agvhel_settings(name)
	_pf_oval(s, "DataTraceEnabled") in {true, "true"}
}

_pf_agvhel_http(name) if {
	api := resolve(name, "Properties.ApiId")
	api in resources_of_type("AWS::ApiGatewayV2::Api")
	_pf_lit(api, "Properties.ProtocolType") == "HTTP"
}
