package cdk_preflight

import rego.v1

# Server-side encryption takes a key ARN, never an alias ARN: the API matches
# KeyARN against arn:.*:kms:[a-zA-Z0-9\-]+:\d{12}:key/[a-zA-Z_0-9+=,.@\-_/]+,
# while the registry schema only asks for arn:.*.
violation contains make_diag_full("pf-firehose-encryption-key-arn-format", "ERROR", name,
	"Properties.DeliveryStreamEncryptionConfigurationInput.KeyARN",
	sprintf("KeyARN '%s' is not a KMS key ARN (arn:...:kms:<region>:<account>:key/<id>); the stream create fails with \"Value at 'deliveryStreamEncryptionConfigurationInput.keyARN' failed to satisfy constraint\"", [v]),
	"Give the ARN of the key itself (key/<key-id>), not of an alias",
	"https://docs.aws.amazon.com/firehose/latest/APIReference/API_DeliveryStreamEncryptionConfigurationInput.html") if {
	some name in resources_of_type("AWS::KinesisFirehose::DeliveryStream")
	v := _pf_lit(name, "Properties.DeliveryStreamEncryptionConfigurationInput.KeyARN")
	is_string(v)
	startswith(v, "arn:")
	not regex.match(`^arn:.*:kms:[a-zA-Z0-9-]+:[0-9]{12}:key/[A-Za-z0-9_+=,.@/-]+$`, v)
}
