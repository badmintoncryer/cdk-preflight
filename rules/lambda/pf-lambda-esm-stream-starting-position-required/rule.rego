package cdk_preflight

import rego.v1

# Kinesis と DynamoDB ストリームのマッピングは StartingPosition が必須（CloudFormation のスキーマでは任意）。
_pf_lssp_fix := "Set StartingPosition (LATEST, TRIM_HORIZON, or AT_TIMESTAMP for Kinesis)"

_pf_lssp_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventsourcemapping.html"

violation contains make_diag_full("pf-lambda-esm-stream-starting-position-required", "ERROR", name,
	"Properties.StartingPosition",
	"a DynamoDB stream mapping without StartingPosition; CreateEventSourceMapping rejects it (\"Value null at 'startingPosition' failed to satisfy constraint\")",
	_pf_lssp_fix, _pf_lssp_url) if {
	some name in _pf_lam_esm
	_pf_lam_is(name, "dynamodb")
	_pf_lam_props(name)
	not _pf_lam_has(name, "StartingPosition")
}

violation contains make_diag_full("pf-lambda-esm-stream-starting-position-required", "ERROR", name,
	"Properties.StartingPosition",
	"a Kinesis stream mapping without StartingPosition; CreateEventSourceMapping rejects it (\"Value null at 'startingPosition' failed to satisfy constraint\")",
	_pf_lssp_fix, _pf_lssp_url) if {
	some name in _pf_lam_esm
	_pf_lam_is(name, "kinesis")
	_pf_lam_props(name)
	not _pf_lam_has(name, "StartingPosition")
}
