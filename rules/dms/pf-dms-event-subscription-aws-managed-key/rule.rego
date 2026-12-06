package cdk_preflight

import rego.v1

# DMS publishes events to SNS from its own account, and the key policy of the AWS
# managed key alias/aws/sns cannot be changed to let it use the key.
# CreateEventSubscription checks this and fails.
_pf_dmsamk_topic(t) if {
	t in resources_of_type("AWS::SNS::Topic")
	k := resolve(t, "Properties.KmsMasterKeyId")
	is_string(k)
	_pf_amk_alias(k, "sns")
}

violation contains make_diag_full("pf-dms-event-subscription-aws-managed-key", "ERROR", name,
	path,
	sprintf("Notifications go to topic '%s', which is encrypted with the AWS managed key alias/aws/sns; DMS cannot use that key, so CreateEventSubscription fails", [t]),
	"Leave the topic unencrypted, or encrypt it with a customer managed key whose key policy lets dms.amazonaws.com use it (kms:GenerateDataKey*, kms:Decrypt)",
	"https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Events.html") if {
	some name in resources_of_type("AWS::DMS::EventSubscription")
	path := "Properties.SnsTopicArn"
	t := resolve(name, path)
	_pf_dmsamk_topic(t)
}
