package cdk_preflight

import rego.v1

# 同じ名前の注釈を 2 回書けない（実測 2026-12-13: "duplicate annotation: @id"。@id と @doc、@id と @ID は通る）。
# 行コメントを外し文字列リテラルを潰した後の @<名前> を数える（文字列の中の @ は数えない）。
_pf_avp_dup_annotation_names(s) := [n |
	some m in regex.find_n(`@\s*[A-Za-z_][A-Za-z_0-9]*`, regex.replace(_pf_cedarlib_nocomment(s), `"(?:\\.|[^"\\])*"`, `""`), -1)
	n := trim_space(trim_prefix(m, "@"))
]

violation contains make_diag_full("pf-avp-policy-duplicate-annotation", "ERROR", name, path,
	sprintf("statement carries the annotation @%v more than once; Verified Permissions answers \"duplicate annotation: @%v\"", [n, n]),
	"Keep one annotation of each name per policy and merge the values into it, or give the second one a different name (annotation names are case-sensitive, so @id and @ID are two names)",
	"https://docs.cedarpolicy.com/policies/syntax-grammar.html") if {
	some [name, path, s] in _pf_cedarlib_all
	names := _pf_avp_dup_annotation_names(s)
	some i, n in names
	some j, n2 in names
	i < j
	n == n2
}
