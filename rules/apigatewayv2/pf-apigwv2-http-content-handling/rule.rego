package cdk_preflight

import rego.v1

# CONVERT_TO_TEXT and CONVERT_TO_BINARY both fail on HTTP APIs, for
# HTTP_PROXY and AWS_PROXY integrations alike (real API 2026-12-10).
violation contains make_diag_full("pf-apigwv2-http-content-handling", "ERROR", name,
	"Properties.ContentHandlingStrategy",
	"ContentHandlingStrategy is set on an integration of an HTTP API; the integration create fails with \"Currently, a ContentHandlingStrategy is not supported for APIs with a protocol type of HTTP\"",
	"Remove ContentHandlingStrategy; HTTP APIs pass bodies through, and a Lambda proxy integration sees binary bodies base64-encoded with isBase64Encoded set",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigatewayv2-integration.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Integration")
	_pf_agvhch_http(name)
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "ContentHandlingStrategy", "__pf_absent") != "__pf_absent"
	props.ContentHandlingStrategy != null
}

_pf_agvhch_http(name) if {
	api := resolve(name, "Properties.ApiId")
	api in resources_of_type("AWS::ApiGatewayV2::Api")
	_pf_lit(api, "Properties.ProtocolType") == "HTTP"
}
