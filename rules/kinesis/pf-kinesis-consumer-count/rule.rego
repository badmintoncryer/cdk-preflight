package cdk_preflight

import rego.v1

# A stream takes at most 20 registered consumers (enhanced fan-out and queues
# combined). Not a Service Quotas entry, so it cannot be raised; the template
# alone shows the count when the consumers name the stream the same way.
_pf_kincc_max := 20

_pf_kincc_stream(c) := s if {
	s := resolve(c, "Properties.StreamARN")
	is_string(s)
}

violation contains make_diag_full("pf-kinesis-consumer-count", "ERROR", c,
	"Properties.StreamARN",
	sprintf("%v consumers register on stream %v, over the limit of %v per stream; the stack fails with \"Maximum number of consumers (enhanced fan-out and queues combined) per stream: 20\"", [n, s, _pf_kincc_max]),
	"Spread the consumers over more streams, or use shared-throughput (GetRecords) readers for the rest",
	"https://docs.aws.amazon.com/streams/latest/dev/service-sizes-and-limits.html") if {
	some c in resources_of_type("AWS::Kinesis::StreamConsumer")
	s := _pf_kincc_stream(c)
	same := [o | some o in resources_of_type("AWS::Kinesis::StreamConsumer"); _pf_kincc_stream(o) == s]
	n := count(same)
	n > _pf_kincc_max
	# one diagnostic per stream, on the consumer that comes last
	c == max(same)
}
