package cdk_preflight

import rego.v1

# RequestTemplates and TemplateSelectionExpression both fail on HTTP APIs,
# for HTTP_PROXY and AWS_PROXY integrations alike (real API 2026-12-10).
_pf_agvhtt_present(name, k) if {
	props := input.resources[name].properties
	is_object(props)
	object.get(props, k, "__pf_absent") != "__pf_absent"
	props[k] != null
}

violation contains make_diag_full("pf-apigwv2-http-transformation-templates", "ERROR", name,
	"Properties.RequestTemplates",
	"RequestTemplates is set on an integration of an HTTP API; the integration create fails with \"Currently, transformation templates are not supported for APIs with a protocol type of HTTP\"",
	"Remove RequestTemplates; to change a request on an HTTP API, use RequestParameters parameter mapping (append:/overwrite:/remove:), or use a REST API (AWS::ApiGateway::*) for mapping templates",
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-parameter-mapping.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Integration")
	_pf_agvhtt_http(name)
	_pf_agvhtt_present(name, "RequestTemplates")
	# An empty map sends no template, and the create succeeds (#573).
	object.get(input.resources[name].properties, "RequestTemplates", null) != {}
}

violation contains make_diag_full("pf-apigwv2-http-transformation-templates", "ERROR", name,
	"Properties.TemplateSelectionExpression",
	"TemplateSelectionExpression is set on an integration of an HTTP API; the integration create fails with \"Currently, transformation templates are not supported for APIs with a protocol type of HTTP\"",
	"Remove TemplateSelectionExpression; HTTP APIs have no mapping templates to select",
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-parameter-mapping.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Integration")
	_pf_agvhtt_http(name)
	_pf_agvhtt_present(name, "TemplateSelectionExpression")
}

_pf_agvhtt_http(name) if {
	api := resolve(name, "Properties.ApiId")
	api in resources_of_type("AWS::ApiGatewayV2::Api")
	_pf_lit(api, "Properties.ProtocolType") == "HTTP"
}
