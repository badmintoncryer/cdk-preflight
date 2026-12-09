package cdk_preflight

import rego.v1

_pf_cgdrum_member(cbs, d) if {
	some c in cbs
	c.value == d
}

violation contains make_diag_full("pf-cognito-default-redirect-uri-member", "ERROR", name,
	"Properties.DefaultRedirectURI",
	sprintf("DefaultRedirectURI '%s' is not in CallbackURLs; the client create fails with \"The default redirect URI %s is not in the callback URIs list.\"", [d, d]),
	"Use one of the CallbackURLs as the DefaultRedirectURI",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cognito-userpoolclient.html") if {
	some name in resources_of_type("AWS::Cognito::UserPoolClient")
	d := resolve(name, "Properties.DefaultRedirectURI")
	is_string(d)
	not input.resources[d]
	cbs := flatten_list(name, "Properties.CallbackURLs")
	count(cbs) > 0
	not _pf_list_unknown(name, "Properties.CallbackURLs")
	not _pf_cgdrum_member(cbs, d)
}

# CallbackURLs が無い（または空のリテラル リスト）ときも、DefaultRedirectURI はリストに無いので拒否される
# （2026-12-09 us-east-1 の fail.no-callbacks で実測。OAuth を有効にしていないクライアントでも同じ）。
_pf_cgdrum_no_callbacks(name) if {
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "CallbackURLs", "__pf_absent") == "__pf_absent"
}

_pf_cgdrum_no_callbacks(name) if {
	props := input.resources[name].properties
	is_object(props)
	props.CallbackURLs == []
}

violation contains make_diag_full("pf-cognito-default-redirect-uri-member", "ERROR", name,
	"Properties.DefaultRedirectURI",
	sprintf("DefaultRedirectURI '%s' is set but CallbackURLs is empty; the client create fails with \"The default redirect URI %s is not in the callback URIs list.\"", [d, d]),
	"Add the DefaultRedirectURI to CallbackURLs, or drop DefaultRedirectURI",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cognito-userpoolclient.html") if {
	some name in resources_of_type("AWS::Cognito::UserPoolClient")
	d := _pf_lit(name, "Properties.DefaultRedirectURI")
	is_string(d)
	_pf_cgdrum_no_callbacks(name)
}
