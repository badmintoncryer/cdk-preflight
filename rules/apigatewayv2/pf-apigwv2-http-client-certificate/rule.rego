package cdk_preflight

import rego.v1

# Real API 2026-12-10: CreateStage on an HTTP API with any ClientCertificateId
# answers "Client Certificates are currently not supported for APIs with a
# protocol type of HTTP" before looking the certificate up.
violation contains make_diag_full("pf-apigwv2-http-client-certificate", "ERROR", name,
	"Properties.ClientCertificateId",
	"ClientCertificateId is set on a stage of an HTTP API; the stage create fails with \"Client Certificates are currently not supported for APIs with a protocol type of HTTP\"",
	"Remove ClientCertificateId; for mutual TLS on an HTTP API, set MutualTlsAuthentication on an AWS::ApiGatewayV2::DomainName instead",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigatewayv2-stage.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Stage")
	_pf_agvhcc_http(name)
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "ClientCertificateId", "__pf_absent") != "__pf_absent"
	props.ClientCertificateId != null
}

_pf_agvhcc_http(name) if {
	api := resolve(name, "Properties.ApiId")
	api in resources_of_type("AWS::ApiGatewayV2::Api")
	_pf_lit(api, "Properties.ProtocolType") == "HTTP"
}
