package cdk_preflight

import rego.v1

# AllowedOAuthFlows の値はサービスの API モデルが閉じた列挙で、大文字小文字も区別する（レジストリ スキーマには enum が無い）。
# 本物の CreateUserPoolClient（2026-12-09 us-east-1）: "Value '[CODE]' at 'allowedOAuthFlows' failed to satisfy constraint:
# Member must satisfy constraint: [Member must satisfy enum value set: [implicit, client_credentials, code, jwt_bearer]]"。
_pf_cgofe_flows := {"code", "implicit", "client_credentials", "jwt_bearer"}

violation contains make_diag_full("pf-cognito-oauth-flows-enum", "ERROR", name,
	sprintf("Properties.AllowedOAuthFlows.%d", [f.index]),
	sprintf("AllowedOAuthFlows value '%s' is not one of code, implicit, client_credentials, jwt_bearer (lower case); the client create fails with \"Member must satisfy enum value set\"", [v]),
	"Use code, implicit, client_credentials or jwt_bearer, in lower case",
	"https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_CreateUserPoolClient.html") if {
	some name in resources_of_type("AWS::Cognito::UserPoolClient")
	some f in flatten_list(name, "Properties.AllowedOAuthFlows")
	v := f.value
	_pf_is_lit(v)
	is_string(v)
	not v in _pf_cgofe_flows
}
