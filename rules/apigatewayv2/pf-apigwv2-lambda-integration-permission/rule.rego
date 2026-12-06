package cdk_preflight

import rego.v1

# An HTTP API calls a Lambda integration through the function's resource-based
# policy unless the integration names CredentialsArn, and CreateIntegration does not
# check that the policy lets apigateway.amazonaws.com in. An integration whose
# IntegrationUri is a function of this template (Fn::GetAtt <Function>.Arn, or the
# invocation URI form), with no AWS::Lambda::Permission here for that principal,
# deploys and then every request returns 500. WARN: the permission can be added
# outside this template, which the template cannot show.
_pf_apiv2lp_fn(name) := fn if fn := _pf_lamperm_fn(resolve(name, "Properties.IntegrationUri"))

_pf_apiv2lp_fn(name) := fn if fn := _pf_lamperm_uri_fn(object.get(input.resources[name].properties, "IntegrationUri", null))

violation contains make_diag_full("pf-apigwv2-lambda-integration-permission", "WARN", name,
	"Properties.IntegrationUri",
	sprintf("The integration calls function '%s', and no AWS::Lambda::Permission in this template lets apigateway.amazonaws.com invoke it (and CredentialsArn is not set); every request routed here returns 500", [fn]),
	sprintf("Add an AWS::Lambda::Permission with FunctionName %s, Action lambda:InvokeFunction, Principal apigateway.amazonaws.com and SourceArn the API's execute-api ARN, or set CredentialsArn", [fn]),
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-integrations-lambda.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Integration")
	props := input.resources[name].properties
	is_object(props)
	_pf_lit(name, "Properties.IntegrationType") == "AWS_PROXY"
	object.get(props, "CredentialsArn", "__pf_absent") == "__pf_absent"
	fn := _pf_apiv2lp_fn(name)
	_pf_lamperm_missing(fn, "apigateway.amazonaws.com")
}
