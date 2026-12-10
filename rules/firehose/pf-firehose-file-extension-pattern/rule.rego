package cdk_preflight

import rego.v1

# The API matches FileExtension against ^(|\.[0-9a-z!\-_.*'()]+)$: empty, or
# a period followed by lower-case letters, digits and a few symbols. The
# registry schema's pattern has no end anchor, so the engine rejects ".JSON"
# but not ".json.GZ" or ".a b" (a valid ".json" is found inside them).
violation contains make_diag_full("pf-firehose-file-extension-pattern", "ERROR", name,
	"Properties.ExtendedS3DestinationConfiguration.FileExtension",
	sprintf("FileExtension '%s' is not a period followed by lower-case letters, digits or !-_.*'(); the stream create fails with \"Value at 'extendedS3DestinationConfiguration.fileExtension' failed to satisfy constraint\"", [v]),
	"Start the extension with a period and write it in lower case, e.g. .json or .json.gz",
	"https://docs.aws.amazon.com/firehose/latest/APIReference/API_ExtendedS3DestinationConfiguration.html") if {
	some name in resources_of_type("AWS::KinesisFirehose::DeliveryStream")
	v := _pf_lit(name, "Properties.ExtendedS3DestinationConfiguration.FileExtension")
	is_string(v)
	v != ""
	not regex.match(`^\.[0-9a-z!_.*'()-]+$`, v)
}
