package cdk_preflight

import rego.v1

# The API matches DeliveryStreamName against [a-zA-Z0-9_.-]+ as a whole
# string; the registry schema carries the same pattern unanchored, so a name
# with one bad character passes every schema layer ("a b" matches "a").
violation contains make_diag_full("pf-firehose-stream-name-pattern", "ERROR", name,
	"Properties.DeliveryStreamName",
	sprintf("DeliveryStreamName '%s' has a character other than a letter, digit, underscore, period or hyphen; the stream create fails with \"Value at 'deliveryStreamName' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+\"", [v]),
	"Use only A-Z, a-z, 0-9, underscore, period and hyphen in the name",
	"https://docs.aws.amazon.com/firehose/latest/APIReference/API_CreateDeliveryStream.html") if {
	some name in resources_of_type("AWS::KinesisFirehose::DeliveryStream")
	v := _pf_lit(name, "Properties.DeliveryStreamName")
	is_string(v)
	v != ""
	not regex.match(`^[A-Za-z0-9_.-]+$`, v)
}
