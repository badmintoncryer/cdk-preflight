package cdk_preflight

import rego.v1

# SES publishes events to SNS as itself, and the key policy of the AWS managed key
# alias/aws/sns cannot be changed to let it use the key. Creating the event
# destination checks this and fails ("Access denied to KMS key for SNS topic").
_pf_sesamk_topic(t) if {
	t in resources_of_type("AWS::SNS::Topic")
	k := resolve(t, "Properties.KmsMasterKeyId")
	is_string(k)
	_pf_amk_alias(k, "sns")
}

violation contains make_diag_full("pf-ses-event-destination-sns-aws-managed-key", "ERROR", name,
	path,
	sprintf("Notifications go to topic '%s', which is encrypted with the AWS managed key alias/aws/sns; SES cannot use that key, so creating the event destination fails (Access denied to KMS key for SNS topic)", [t]),
	"Leave the topic unencrypted, or encrypt it with a customer managed key whose key policy lets ses.amazonaws.com use it (kms:GenerateDataKey*, kms:Decrypt)",
	"https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-sns.html") if {
	some name in resources_of_type("AWS::SES::ConfigurationSetEventDestination")
	path := "Properties.EventDestination.SnsDestination.TopicARN"
	t := resolve(name, path)
	_pf_sesamk_topic(t)
}
