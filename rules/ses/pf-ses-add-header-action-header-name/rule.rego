package cdk_preflight

import rego.v1

# Actions の要素から、指定した種類のアクション（条件で消えうるマーカーではない実体）を添字つきで返す。
_pf_seshdrname_actions(name) := [[i, a] |
	some i, e in _pf_sesrx_actions(name)
	is_object(e)
	a := object.get(e, "AddHeaderAction", null)
	is_object(a)
	not _pf_sesrx_marker(a)
]

# スキーマは HeaderName を素の文字列で通す（パターンも長さも持たない）。SES は英数字とダッシュだけ、50 文字までを受け付ける
# （api 2026-12-17 us-east-1: _ . : / + ~ ! # $ % & ' * ^ | ` " @ = ? ; , [ { \ 空白 タブ 非 ASCII と空文字、51 文字は
# "Invalid header name"。先頭や末尾のダッシュ、数字始まり、50 文字は通る）。
violation contains make_diag_full("pf-ses-add-header-action-header-name", "ERROR", name,
	sprintf("Properties.Rule.Actions[%d].AddHeaderAction.HeaderName", [i]),
	sprintf("AddHeaderAction.HeaderName '%v' is not a header name SES accepts; the stack fails with \"Invalid header name: %v\"", [h, h]),
	"Use 1 to 50 ASCII letters, digits and dashes (X-My-Header); underscores, periods and colons are rejected even though RFC 5322 allows some of them",
	"https://docs.aws.amazon.com/ses/latest/APIReference/API_AddHeaderAction.html") if {
	some name in resources_of_type("AWS::SES::ReceiptRule")
	some pair in _pf_seshdrname_actions(name)
	i := pair[0]
	h := object.get(pair[1], "HeaderName", null)
	_pf_ses_lit(h)
	not regex.match(`^[A-Za-z0-9-]{1,50}$`, h)
}
