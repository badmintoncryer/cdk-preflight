package cdk_preflight

import rego.v1

# AWS CodeStar Notifications publishes to SNS as itself (codestar-notifications.amazonaws.com), and the key policy of the AWS managed
# key alias/aws/sns cannot be changed to let it use the key, so a topic encrypted
# with that key never receives its notifications.
_pf_csnamk_topic(t) if {
	t in resources_of_type("AWS::SNS::Topic")
	k := resolve(t, "Properties.KmsMasterKeyId")
	is_string(k)
	_pf_amk_alias(k, "sns")
}

violation contains make_diag_full("pf-codestar-notification-sns-aws-managed-key", "ERROR", name,
	path,
	sprintf("Notifications go to topic '%s', which is encrypted with the AWS managed key alias/aws/sns; AWS CodeStar Notifications cannot use that key", [t]),
	"Leave the topic unencrypted, or encrypt it with a customer managed key whose key policy lets codestar-notifications.amazonaws.com use it (kms:GenerateDataKey*, kms:Decrypt)",
	"https://docs.aws.amazon.com/dtconsole/latest/userguide/set-up-sns.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	some i, _ in object.get(input.resources[name].properties, "Targets", [])
	_pf_lit(name, sprintf("Properties.Targets.%d.TargetType", [i])) == "SNS"
	path := sprintf("Properties.Targets.%d.TargetAddress", [i])
	t := resolve(name, path)
	_pf_csnamk_topic(t)
}
