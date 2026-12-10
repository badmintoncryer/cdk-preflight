package cdk_preflight

import rego.v1

# A PRIVATE REST API cannot be deployed without a resource policy. Judged only
# when the api is in this template with a literal PRIVATE endpoint type and no
# Policy, Body, BodyS3Location or CloneFrom (an OpenAPI body can carry
# x-amazon-apigateway-policy, a clone copies the source's policy). Absence is
# proven on the preprocessed document (see AGENTS.md).
_pf_apgpar_absent(api, key) if {
	props := input.resources[api].properties
	is_object(props)
	object.get(props, key, "__pf_absent") == "__pf_absent"
}

_pf_apgpar_private(api) if {
	types := resolve(api, "Properties.EndpointConfiguration.Types")
	is_array(types)
	some i, _ in types
	_pf_lit(api, sprintf("Properties.EndpointConfiguration.Types.%d", [i])) == "PRIVATE"
}

violation contains make_diag_full("pf-apigw-private-api-resource-policy", "ERROR", name,
	"Properties.RestApiId",
	sprintf("REST API '%s' is PRIVATE and has no Policy; the deployment fails with \"Private REST API doesn't have a resource policy attached to it\"", [api]),
	"Give the RestApi a Policy that allows execute-api:Invoke (usually restricted with an aws:SourceVpce or aws:SourceVpc condition); in CDK, set the policy prop of RestApi",
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-private-api-create.html") if {
	some name in resources_of_type("AWS::ApiGateway::Deployment")
	api := resolve(name, "Properties.RestApiId")
	api in resources_of_type("AWS::ApiGateway::RestApi")
	_pf_apgpar_private(api)
	_pf_apgpar_absent(api, "Policy")
	_pf_apgpar_absent(api, "Body")
	_pf_apgpar_absent(api, "BodyS3Location")
	_pf_apgpar_absent(api, "CloneFrom")
}
