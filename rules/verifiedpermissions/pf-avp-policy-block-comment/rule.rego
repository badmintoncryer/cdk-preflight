package cdk_preflight

import rego.v1

# Cedar のコメントは // の行コメントだけで、/* ... */ は無い（実測 2026-12-13: "Failed to validate policy body"）。
# 行コメントを外し文字列リテラルを潰した後に /* が残れば判定する（文字列の中の /* は数えない）。
_pf_avp_block_comment_text(s) := regex.replace(_pf_cedarlib_nocomment(s), `"(?:\\.|[^"\\])*"`, `""`)

violation contains make_diag_full("pf-avp-policy-block-comment", "ERROR", name, path,
	"statement carries a /* block comment */; Cedar has only // line comments and rejects the statement as \"Failed to validate policy body\"",
	"Rewrite the comment as one or more lines starting with // (each runs to the end of its line)",
	"https://docs.cedarpolicy.com/policies/syntax-grammar.html") if {
	some [name, path, s] in _pf_cedarlib_all
	contains(_pf_avp_block_comment_text(s), "/*")
}
