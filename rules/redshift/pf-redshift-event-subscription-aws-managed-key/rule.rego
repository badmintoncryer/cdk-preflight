package cdk_preflight

import rego.v1

# Redshift publishes event notifications to SNS as itself, and the key policy of the
# AWS managed key alias/aws/sns cannot be changed to let it use the key.
# CreateEventSubscription checks this and rejects the subscription ("Failed to
# create Subscription. No authorization on Topic").
violation contains make_diag_full("pf-redshift-event-subscription-aws-managed-key", "ERROR", name,
	"Properties.SnsTopicArn",
	sprintf("Events go to topic '%s', which is encrypted with the AWS managed key alias/aws/sns; Redshift cannot use that key, so CreateEventSubscription rejects it (No authorization on Topic)", [t]),
	"Leave the topic unencrypted, or encrypt it with a customer managed key whose key policy lets redshift.amazonaws.com use it (kms:GenerateDataKey*, kms:Decrypt)",
	"https://docs.aws.amazon.com/redshift/latest/mgmt/working-with-event-notifications.html") if {
	some name in resources_of_type("AWS::Redshift::EventSubscription")
	t := resolve(name, "Properties.SnsTopicArn")
	t in resources_of_type("AWS::SNS::Topic")
	k := resolve(t, "Properties.KmsMasterKeyId")
	is_string(k)
	_pf_amk_alias(k, "sns")
}
