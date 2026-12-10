package cdk_preflight

import rego.v1

_pf_kinpsc_url := "https://docs.aws.amazon.com/kinesis/latest/APIReference/API_CreateStream.html"

# An omitted StreamModeDetails is PROVISIONED to CloudFormation (the schema
# default), so a stream with neither StreamModeDetails nor ShardCount fails
# the same way (measured 2026-12-10, us-east-1) — while the CreateStream API
# alone would create it ON_DEMAND.
violation contains make_diag_full("pf-kinesis-provisioned-shard-count", "ERROR", name,
	"Properties.ShardCount",
	sprintf("StreamMode is PROVISIONED%v but ShardCount is missing; the stack fails with \"ShardCount is expected when StreamMode=PROVISIONED\"", [how]),
	"Set ShardCount, or switch StreamModeDetails.StreamMode to ON_DEMAND",
	_pf_kinpsc_url) if {
	some name in resources_of_type("AWS::Kinesis::Stream")
	props := _pf_kinlib_props(name)
	not _pf_kinlib_has(props, "ShardCount")
	how := _pf_kinpsc_mode(name, props)
}

_pf_kinpsc_mode(name, props) := "" if {
	_pf_lit(name, "Properties.StreamModeDetails.StreamMode") == "PROVISIONED"
} else := " (the default when StreamModeDetails is omitted)" if {
	not _pf_kinlib_has(props, "StreamModeDetails")
}
