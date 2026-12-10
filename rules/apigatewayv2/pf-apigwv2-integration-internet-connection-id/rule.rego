package cdk_preflight

import rego.v1

# ConnectionType defaults to INTERNET: an omitted ConnectionType fails the
# same way as an explicit one. HTTP and WebSocket APIs, HTTP_PROXY and
# AWS_PROXY integrations answer the same (real API 2026-12-10).
_pf_agvicid_present(props, k) if {
	object.get(props, k, "__pf_absent") != "__pf_absent"
	props[k] != null
}

violation contains make_diag_full("pf-apigwv2-integration-internet-connection-id", "ERROR", name,
	"Properties.ConnectionId",
	"ConnectionId is set on an integration whose ConnectionType is INTERNET; the integration create fails with \"INTERNET ConnectionType does not support connection ids.\"",
	"Set ConnectionType: VPC_LINK when ConnectionId names a VPC link, or remove ConnectionId for an integration that goes over the internet",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigatewayv2-integration.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Integration")
	props := input.resources[name].properties
	is_object(props)
	_pf_agvicid_present(props, "ConnectionId")
	_pf_lit(name, "Properties.ConnectionType") == "INTERNET"
}

violation contains make_diag_full("pf-apigwv2-integration-internet-connection-id", "ERROR", name,
	"Properties.ConnectionId",
	"ConnectionId is set but ConnectionType is omitted, so it defaults to INTERNET; the integration create fails with \"INTERNET ConnectionType does not support connection ids.\"",
	"Add ConnectionType: VPC_LINK when ConnectionId names a VPC link, or remove ConnectionId",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigatewayv2-integration.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Integration")
	props := input.resources[name].properties
	is_object(props)
	_pf_agvicid_present(props, "ConnectionId")
	object.get(props, "ConnectionType", "__pf_absent") == "__pf_absent"
}
