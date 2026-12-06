package cdk_preflight

import rego.v1

# A REST API calls a Lambda proxy integration (AWS_PROXY, the kind measured) through the function's resource-based
# policy unless the integration names Credentials, and PutIntegration does not
# check that the policy lets apigateway.amazonaws.com in. A Lambda integration of a
# function in this template, with no AWS::Lambda::Permission here for that
# principal, deploys and then every request returns 500. The Uri is read when it is
# an Fn::Sub with ${<Function>.Arn} or an Fn::Join with Fn::GetAtt <Function>.Arn,
# the two forms the CDK and hand-written templates use. WARN: the permission can
# be added outside this template, which the template cannot show.
violation contains make_diag_full("pf-apigw-lambda-integration-permission", "WARN", name,
	"Properties.Integration.Uri",
	sprintf("The Lambda integration calls function '%s', and no AWS::Lambda::Permission in this template lets apigateway.amazonaws.com invoke it (and Integration.Credentials is not set); every request to this method returns 500", [fn]),
	sprintf("Add an AWS::Lambda::Permission with FunctionName %s, Action lambda:InvokeFunction, Principal apigateway.amazonaws.com and SourceArn the API's execute-api ARN, or set Integration.Credentials to a role that may invoke it", [fn]),
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-lambda-proxy-integrations.html") if {
	some name in resources_of_type("AWS::ApiGateway::Method")
	props := input.resources[name].properties
	is_object(props)
	integ := object.get(props, "Integration", null)
	is_object(integ)
	object.get(integ, "Type", null) == "AWS_PROXY"
	object.get(integ, "Credentials", "__pf_absent") == "__pf_absent"
	fn := _pf_lamperm_uri_fn(object.get(integ, "Uri", null))
	_pf_lamperm_missing(fn, "apigateway.amazonaws.com")
}
