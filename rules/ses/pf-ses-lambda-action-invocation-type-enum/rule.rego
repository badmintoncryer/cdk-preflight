package cdk_preflight

import rego.v1

# Actions の要素から、指定した種類のアクション（条件で消えうるマーカーではない実体）を添字つきで返す。
_pf_seslambdainv_actions(name) := [[i, a] |
	some i, e in _pf_sesrx_actions(name)
	is_object(e)
	a := object.get(e, "LambdaAction", null)
	is_object(a)
	not _pf_sesrx_marker(a)
]

# スキーマは InvocationType を素の文字列で通す。SES の列挙は [RequestResponse, Event] で、大文字小文字を区別する（api 2026-12-17 us-east-1: event は、関数の有無を確かめる前に拒否）。
violation contains make_diag_full("pf-ses-lambda-action-invocation-type-enum", "ERROR", name,
	sprintf("Properties.Rule.Actions[%d].LambdaAction.InvocationType", [i]),
	sprintf("LambdaAction.InvocationType '%v' is not one of Event / RequestResponse; the stack fails with \"Value at 'rule.actions.N.member.lambdaAction.invocationType' failed to satisfy constraint: Member must satisfy enum value set\"", [v]),
	"Use Event or RequestResponse, spelled exactly (EVENT and event are rejected)",
	"https://docs.aws.amazon.com/ses/latest/APIReference/API_LambdaAction.html") if {
	some name in resources_of_type("AWS::SES::ReceiptRule")
	some pair in _pf_seslambdainv_actions(name)
	i := pair[0]
	v := object.get(pair[1], "InvocationType", null)
	_pf_ses_lit(v)
	not v in {"Event", "RequestResponse"}
}
