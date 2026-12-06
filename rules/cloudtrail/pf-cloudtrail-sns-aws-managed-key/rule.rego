package cdk_preflight

import rego.v1

# CloudTrail publishes a notification for every log file it delivers as itself
# (cloudtrail.amazonaws.com), and the key policy of the AWS managed key
# alias/aws/sns cannot be changed to let it use the key. CreateTrail checks this and
# rejects the trail ("The customer-managed key (CMK) associated with this SNS topic
# either does not exist or does not allow access to CloudTrail").
_pf_ctsnsamk_topic(v) := v if {
	is_string(v)
	v in resources_of_type("AWS::SNS::Topic")
}

_pf_ctsnsamk_topic(v) := r if {
	is_object(v)
	_pf_oval(v, "__kind") in {"getatt:TopicName", "getatt:TopicArn"}
	r := _pf_oval(v, "__ref")
	r in resources_of_type("AWS::SNS::Topic")
}

violation contains make_diag_full("pf-cloudtrail-sns-aws-managed-key", "ERROR", name,
	"Properties.SnsTopicName",
	sprintf("Log file notifications go to topic '%s', which is encrypted with the AWS managed key alias/aws/sns; CloudTrail cannot use that key, so CreateTrail rejects the trail", [t]),
	"Leave the topic unencrypted, or encrypt it with a customer managed key whose key policy lets cloudtrail.amazonaws.com use it (kms:GenerateDataKey*, kms:Decrypt)",
	"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/configure-sns-notifications-for-cloudtrail.html") if {
	some name in resources_of_type("AWS::CloudTrail::Trail")
	t := _pf_ctsnsamk_topic(resolve(name, "Properties.SnsTopicName"))
	k := resolve(t, "Properties.KmsMasterKeyId")
	is_string(k)
	_pf_amk_alias(k, "sns")
}
