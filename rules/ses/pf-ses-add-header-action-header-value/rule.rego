package cdk_preflight

import rego.v1

# Actions の要素から、指定した種類のアクション（条件で消えうるマーカーではない実体）を添字つきで返す。
_pf_seshdrvalue_actions(name) := [[i, a] |
	some i, e in _pf_sesrx_actions(name)
	is_object(e)
	a := object.get(e, "AddHeaderAction", null)
	is_object(a)
	not _pf_sesrx_marker(a)
]

# スキーマは HeaderValue を素の文字列で通す。SES は改行（CR / LF）を拒み、2,048 文字までを受け付ける
# （api 2026-12-17 us-east-1: "a\nb" と "a\rb" は "Invalid header value"、2,049 文字は "Header value exceeds 2048 characters"。
# タブ、NUL、DEL、非 ASCII、空文字、2,048 文字は通る）。
_pf_seshdrvalue_values(name) := [[i, v] |
	some pair in _pf_seshdrvalue_actions(name)
	i := pair[0]
	v := object.get(pair[1], "HeaderValue", null)
	_pf_ses_lit(v)
]

violation contains make_diag_full("pf-ses-add-header-action-header-value", "ERROR", name,
	sprintf("Properties.Rule.Actions[%d].AddHeaderAction.HeaderValue", [i]),
	sprintf("AddHeaderAction.HeaderValue is %d characters; the stack fails with \"Header value exceeds 2048 characters\"", [count(v)]),
	"Shorten the value to 2,048 characters or fewer; SES adds it as one header line, so there is no way to split it across actions of the same header",
	"https://docs.aws.amazon.com/ses/latest/APIReference/API_AddHeaderAction.html") if {
	some name in resources_of_type("AWS::SES::ReceiptRule")
	some pair in _pf_seshdrvalue_values(name)
	i := pair[0]
	v := pair[1]
	count(v) > 2048
}

violation contains make_diag_full("pf-ses-add-header-action-header-value", "ERROR", name,
	sprintf("Properties.Rule.Actions[%d].AddHeaderAction.HeaderValue", [i]),
	"AddHeaderAction.HeaderValue contains a line break; the stack fails with \"Invalid header value\"",
	"Remove the CR and LF characters; to add a second header, add another AddHeaderAction entry",
	"https://docs.aws.amazon.com/ses/latest/APIReference/API_AddHeaderAction.html") if {
	some name in resources_of_type("AWS::SES::ReceiptRule")
	some pair in _pf_seshdrvalue_values(name)
	i := pair[0]
	v := pair[1]
	regex.match(`[\r\n]`, v)
}
