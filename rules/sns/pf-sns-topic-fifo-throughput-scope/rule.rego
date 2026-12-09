package cdk_preflight

import rego.v1

# FifoThroughputScope of a FIFO topic takes Topic or MessageGroup, spelled exactly so:
# CreateTopic rejects Other, topic, TOPIC and messageGroup with "Invalid
# FifoThroughputScope: <value>" (measured 2026-12-09). On a standard topic the attribute
# is unknown altogether, which pf-sns-fifo-only-attributes reports.
_pf_snsfts_values := {"Topic", "MessageGroup"}

violation contains make_diag_full("pf-sns-topic-fifo-throughput-scope", "ERROR", name,
	"Properties.FifoThroughputScope",
	sprintf("FifoThroughputScope '%s' is not Topic or MessageGroup; CreateTopic fails with \"Invalid parameter: Attributes Reason: Invalid FifoThroughputScope: %s\"", [v, v]),
	"Set FifoThroughputScope to Topic or MessageGroup (case-sensitive)",
	"https://docs.aws.amazon.com/sns/latest/dg/fifo-high-throughput.html") if {
	some name in resources_of_type("AWS::SNS::Topic")
	_pf_lit(name, "Properties.FifoTopic") in {true, "true"}
	v := _pf_lit(name, "Properties.FifoThroughputScope")
	is_string(v)
	not v in _pf_snsfts_values
}
