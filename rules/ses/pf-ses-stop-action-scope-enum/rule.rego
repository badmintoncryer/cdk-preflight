package cdk_preflight

import rego.v1

# Actions の要素から、指定した種類のアクション（条件で消えうるマーカーではない実体）を添字つきで返す。
_pf_sesstopscope_actions(name) := [[i, a] |
	some i, e in _pf_sesrx_actions(name)
	is_object(e)
	a := object.get(e, "StopAction", null)
	is_object(a)
	not _pf_sesrx_marker(a)
]

# スキーマは Scope を素の文字列で通す。SES の列挙は [RuleSet] だけで、大文字小文字を区別する（api 2026-12-17 us-east-1: ruleset と RULESET は拒否）。
violation contains make_diag_full("pf-ses-stop-action-scope-enum", "ERROR", name,
	sprintf("Properties.Rule.Actions[%d].StopAction.Scope", [i]),
	sprintf("StopAction.Scope '%v' is not one of RuleSet; the stack fails with \"Value at 'rule.actions.N.member.stopAction.scope' failed to satisfy constraint: Member must satisfy enum value set\"", [v]),
	"Use RuleSet, spelled exactly; it is the only scope SES has",
	"https://docs.aws.amazon.com/ses/latest/APIReference/API_StopAction.html") if {
	some name in resources_of_type("AWS::SES::ReceiptRule")
	some pair in _pf_sesstopscope_actions(name)
	i := pair[0]
	v := object.get(pair[1], "Scope", null)
	_pf_ses_lit(v)
	not v in {"RuleSet"}
}
