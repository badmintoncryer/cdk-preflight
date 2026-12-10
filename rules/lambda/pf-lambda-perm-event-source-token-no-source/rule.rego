package cdk_preflight

import rego.v1

# EventSourceToken（Alexa Smart Home）を書いた権限には SourceArn も SourceAccount も書けない。
_pf_lpet_fix := "Drop SourceArn and SourceAccount when the permission carries an EventSourceToken"

_pf_lpet_url := "https://docs.aws.amazon.com/lambda/latest/api/API_AddPermission.html"

violation contains make_diag_full("pf-lambda-perm-event-source-token-no-source", "ERROR", name,
	"Properties.SourceAccount",
	"SourceAccount together with EventSourceToken; AddPermission rejects the pair (\"Source account and source ARN should not be used together with event source token\")",
	_pf_lpet_fix, _pf_lpet_url) if {
	some name in _pf_lam_perm
	_pf_lam_has(name, "EventSourceToken")
	_pf_lam_has(name, "SourceAccount")
}

violation contains make_diag_full("pf-lambda-perm-event-source-token-no-source", "ERROR", name,
	"Properties.SourceArn",
	"SourceArn together with EventSourceToken; AddPermission rejects the pair (\"Source account and source ARN should not be used together with event source token\")",
	_pf_lpet_fix, _pf_lpet_url) if {
	some name in _pf_lam_perm
	_pf_lam_has(name, "EventSourceToken")
	_pf_lam_has(name, "SourceArn")
}
