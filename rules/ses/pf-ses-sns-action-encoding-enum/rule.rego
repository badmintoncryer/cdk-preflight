package cdk_preflight

import rego.v1

# Actions の要素から、指定した種類のアクション（条件で消えうるマーカーではない実体）を添字つきで返す。
_pf_sessnsenc_actions(name) := [[i, a] |
	some i, e in _pf_sesrx_actions(name)
	is_object(e)
	a := object.get(e, "SNSAction", null)
	is_object(a)
	not _pf_sesrx_marker(a)
]

# スキーマは Encoding を素の文字列で通す。SES の列挙は [Base64, UTF-8] で、大文字小文字を区別する（api 2026-12-17 us-east-1: utf-8 と base64 は、トピックの有無を確かめる前に拒否）。
violation contains make_diag_full("pf-ses-sns-action-encoding-enum", "ERROR", name,
	sprintf("Properties.Rule.Actions[%d].SNSAction.Encoding", [i]),
	sprintf("SNSAction.Encoding '%v' is not one of UTF-8 / Base64; the stack fails with \"Value at 'rule.actions.N.member.sNSAction.encoding' failed to satisfy constraint: Member must satisfy enum value set\"", [v]),
	"Use UTF-8 or Base64, spelled exactly (utf-8 and base64 are rejected)",
	"https://docs.aws.amazon.com/ses/latest/APIReference/API_SNSAction.html") if {
	some name in resources_of_type("AWS::SES::ReceiptRule")
	some pair in _pf_sessnsenc_actions(name)
	i := pair[0]
	v := object.get(pair[1], "Encoding", null)
	_pf_ses_lit(v)
	not v in {"UTF-8", "Base64"}
}
