package cdk_preflight

import rego.v1

# "<identifier>/<scope>" のスコープは、その identifier のリソースサーバーが Scopes に持っていなければならない。
# pf-cognito-oauth-scopes-unknown は identifier の前置きしか見ないので、リソースサーバーはあるがスコープ名が無い
# （read だけ定義して write を要求する）形を通していた。2026-12-09 に emulator-sweep（cognito-userpoolclient）の
# 検知漏れ疑いとして出て、本物の CreateUserPoolClient でも ScopeDoesNotExistException
# "Invalid scope requested: api2/write" で拒否された。
# 判定するのは、同じプールにその identifier のリソースサーバーがあり、そのどれもが Scopes を数えられるリテラルの
# リストで書いていて（参照・Fn::If なし）、どのスコープ名もリテラルのときだけ。
_pf_cgosnr_rs(pool, id) := rs if {
	some rs in resources_of_type("AWS::Cognito::UserPoolResourceServer")
	resolve(rs, "Properties.UserPoolId") == pool
	_pf_lit(rs, "Properties.Identifier") == id
}

_pf_cgosnr_unreadable(rs) if not _pf_countable_list(rs, "Properties.Scopes")

_pf_cgosnr_unreadable(rs) if _pf_list_unknown(rs, "Properties.Scopes")

_pf_cgosnr_unreadable(rs) if {
	some s in flatten_list(rs, "Properties.Scopes")
	not _pf_is_lit(object.get(s.value, "ScopeName", null))
}

_pf_cgosnr_has(rs, scope) if {
	some s in flatten_list(rs, "Properties.Scopes")
	s.value.ScopeName == scope
}

violation contains make_diag_full("pf-cognito-oauth-scope-not-in-resource-server", "ERROR", name,
	sprintf("Properties.AllowedOAuthScopes.%d", [s.index]),
	sprintf("OAuth scope '%s' names resource server '%s', which has no scope '%s'; the client create fails with \"Invalid scope requested: %s\"", [v, id, scope, v]),
	"Add the scope to the resource server's Scopes, or request one of the scopes it defines",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cognito-userpoolresourceserver.html") if {
	some name in resources_of_type("AWS::Cognito::UserPoolClient")
	pool := resolve(name, "Properties.UserPoolId")
	pool in resources_of_type("AWS::Cognito::UserPool")
	some s in flatten_list(name, "Properties.AllowedOAuthScopes")
	v := s.value
	_pf_is_lit(v)
	is_string(v)
	parts := split(v, "/")
	count(parts) >= 2
	scope := parts[count(parts) - 1]
	id := trim_suffix(v, concat("", ["/", scope]))
	rss := {rs | some rs in resources_of_type("AWS::Cognito::UserPoolResourceServer"); _pf_cgosnr_rs(pool, id) == rs}
	count(rss) > 0
	every rs in rss {
		not _pf_cgosnr_unreadable(rs)
		not _pf_cgosnr_has(rs, scope)
	}
}
