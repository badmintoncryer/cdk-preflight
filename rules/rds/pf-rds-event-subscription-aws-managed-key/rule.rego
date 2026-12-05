package cdk_preflight

import rego.v1

# RDS publishes event notifications to SNS as itself (events.rds.amazonaws.com), and
# the key policy of the AWS managed key alias/aws/sns cannot be changed to let it
# use the key. CreateEventSubscription does not check this, so a subscription whose
# topic is encrypted with that key deploys and then no event is ever delivered.
violation contains make_diag_full("pf-rds-event-subscription-aws-managed-key", "ERROR", name,
	"Properties.SnsTopicArn",
	sprintf("Events go to topic '%s', which is encrypted with the AWS managed key alias/aws/sns; RDS cannot use that key, so no event is ever delivered", [t]),
	"Leave the topic unencrypted, or encrypt it with a customer managed key whose key policy lets events.rds.amazonaws.com use it (kms:GenerateDataKey*, kms:Decrypt)",
	"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_Events.overview.html") if {
	some name in resources_of_type("AWS::RDS::EventSubscription")
	t := resolve(name, "Properties.SnsTopicArn")
	t in resources_of_type("AWS::SNS::Topic")
	k := resolve(t, "Properties.KmsMasterKeyId")
	is_string(k)
	_pf_amk_alias(k, "sns")
}
