package cdk_preflight

import rego.v1

# 条件（when / unless）の中の単独の = は演算子ではない（実測 2026-12-13: "'=' is not a valid operator in Cedar"）。
# スコープの = は pf-avp-policy-equality-operator が見る。==、!=、<=、>= は対象外。
violation contains make_diag_full("pf-avp-policy-condition-equality-operator", "ERROR", name, path,
	sprintf("condition (%v) uses a single '='; Cedar compares with == and has no assignment", [trim_space(b)]),
	"Use == (or !=, <, <=, >, >=) in the when / unless condition",
	"https://docs.cedarpolicy.com/policies/syntax-grammar.html") if {
	some [name, path, s] in _pf_cedarlib_all
	b := _pf_cedarlib_body(s)
	regex.match(`(^|[^=!<>])=($|[^=])`, b)
}
