package cdk_preflight

import rego.v1

# LogoutURLs は CallbackURLs と同じく #fragment を持てない（pf-cognito-callback-url-fragment の対）。
# 2026-12-09 に emulator-sweep（cognito-userpoolclient）の検知漏れ疑いとして出て、本物の CreateUserPoolClient でも
# "https://example.com/out#f cannot use fragment" で拒否された。
violation contains make_diag_full("pf-cognito-logout-url-fragment", "ERROR", name,
	sprintf("Properties.LogoutURLs.%d", [u.index]),
	sprintf("logout URL '%s' has a fragment; the client create fails with \"%s cannot use fragment\"", [v, v]),
	"Drop the #fragment from the logout URL",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cognito-userpoolclient.html") if {
	some name in resources_of_type("AWS::Cognito::UserPoolClient")
	some u in flatten_list(name, "Properties.LogoutURLs")
	v := u.value
	_pf_is_lit(v)
	is_string(v)
	contains(v, "#")
}
