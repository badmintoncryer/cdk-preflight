package cdk_preflight

import rego.v1

# Actions の要素から SNSAction（条件で消えうるマーカーではない実体）を添字つきで返す。
_pf_sessnstopic_actions(name) := [[i, a] |
	some i, e in _pf_sesrx_actions(name)
	is_object(e)
	a := object.get(e, "SNSAction", null)
	is_object(a)
	not _pf_sesrx_marker(a)
]

# スキーマは SNSAction.TopicArn を任意にしている。SES は SNSAction に何か書くなら TopicArn を要求する（api 2026-12-17 us-east-1:
# {Encoding: UTF-8} は "Member must not be null"）。空の SNSAction {} は API が何もしないアクションとして通すので、ここでは見ない。
violation contains make_diag_full("pf-ses-sns-action-topic-arn-required", "ERROR", name,
	sprintf("Properties.Rule.Actions[%d].SNSAction", [i]),
	sprintf("Actions[%d].SNSAction has no TopicArn; the stack fails with \"Value at 'rule.actions.N.member.sNSAction.topicArn' failed to satisfy constraint: Member must not be null\"", [i]),
	"Set TopicArn to the topic SES publishes the message to (its policy must allow ses.amazonaws.com to sns:Publish), or remove the SNSAction",
	"https://docs.aws.amazon.com/ses/latest/APIReference/API_SNSAction.html") if {
	some name in resources_of_type("AWS::SES::ReceiptRule")
	some pair in _pf_sessnstopic_actions(name)
	i := pair[0]
	count(pair[1]) > 0
	object.get(pair[1], "TopicArn", "__pf_absent") == "__pf_absent"
}
