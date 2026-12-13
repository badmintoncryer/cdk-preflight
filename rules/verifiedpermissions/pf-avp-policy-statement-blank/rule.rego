package cdk_preflight

import rego.v1

# 空白とコメントだけの文は CloudFormation の minLength 1 は通るが、Cedar のパーサが拒否する
# （実測 2026-12-13: " " と "// only a comment" が "Failed to validate policy body"）。
violation contains make_diag_full("pf-avp-policy-statement-blank", "ERROR", name, path,
	"statement holds only whitespace or comments; Verified Permissions rejects it as \"Failed to validate policy body\"",
	"Write one complete policy, such as permit(principal, action, resource); or remove the resource if the policy is not needed",
	"https://docs.cedarpolicy.com/policies/syntax-grammar.html") if {
	some [name, path, s] in _pf_cedarlib_all
	count(s) > 0
	trim_space(_pf_cedarlib_nocomment(s)) == ""
}
