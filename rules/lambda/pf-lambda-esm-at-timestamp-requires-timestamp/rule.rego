package cdk_preflight

import rego.v1

# StartingPosition AT_TIMESTAMP には StartingPositionTimestamp が要る（逆向きは
# pf-lambda-esm-starting-position-timestamp-requires-at-timestamp）。
_pf_lats_fix := "Add StartingPositionTimestamp (Unix seconds), or use LATEST / TRIM_HORIZON"

_pf_lats_url := "https://docs.aws.amazon.com/lambda/latest/api/API_CreateEventSourceMapping.html"

violation contains make_diag_full("pf-lambda-esm-at-timestamp-requires-timestamp", "ERROR", name,
	"Properties.StartingPosition",
	"StartingPosition AT_TIMESTAMP without StartingPositionTimestamp; CreateEventSourceMapping rejects it (\"Need to specify a timestamp\")",
	_pf_lats_fix, _pf_lats_url) if {
	some name in _pf_lam_esm
	_pf_lam_is(name, "kinesis")
	_pf_lit(name, "Properties.StartingPosition") == "AT_TIMESTAMP"
	_pf_lam_props(name)
	not _pf_lam_has(name, "StartingPositionTimestamp")
}
