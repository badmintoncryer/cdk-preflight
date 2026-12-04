package cdk_preflight

import rego.v1

# "The Kinesis Data Streams managed alias 'aws/kinesis' is not accepted" for a
# channel's EncryptionConfiguration.KeyId (schema prose). Streams themselves accept it.
violation contains make_diag_full("pf-kinesis-channel-kms-aws-managed-alias", "ERROR", name,
	"Properties.EncryptionConfiguration.KeyId",
	sprintf("KeyId %s is the AWS managed key alias/aws/kinesis; a Kinesis channel needs a customer managed key", [k]),
	"Use a customer managed KMS key",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-kinesis-channel-encryptionconfiguration.html") if {
	some name in resources_of_type("AWS::Kinesis::Channel")
	k := _pf_lit(name, "Properties.EncryptionConfiguration.KeyId")
	_pf_amk_alias(k, "kinesis")
}
