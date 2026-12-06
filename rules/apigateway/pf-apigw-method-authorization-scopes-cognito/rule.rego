package cdk_preflight

import rego.v1

# Since 2026-12 REST API methods also take JWT authorizers, and the error reads
# "...only valid for COGNITO_USER_POOLS and JWT authorization types" (monthly
# run 2026-12-04, #463), so JWT counts as a scope-carrying type too.
_pf_apgmasc_cognito(name) if resolve(name, "Properties.AuthorizationType") in {"COGNITO_USER_POOLS", "JWT"}

violation contains make_diag_full("pf-apigw-method-authorization-scopes-cognito", "ERROR", name,
	"Properties.AuthorizationScopes",
	"AuthorizationScopes is set on a method whose AuthorizationType is neither COGNITO_USER_POOLS nor JWT; the method create fails with \"Authorization Scopes are only valid for COGNITO_USER_POOLS and JWT authorization types\"",
	"Set AuthorizationType: COGNITO_USER_POOLS or JWT, or drop AuthorizationScopes",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigateway-method.html") if {
	some name in resources_of_type("AWS::ApiGateway::Method")
	_pf_unconditional_list(name, "Properties.AuthorizationScopes")
	count(flatten_list(name, "Properties.AuthorizationScopes")) > 0
	not _pf_apgmasc_cognito(name)
}
