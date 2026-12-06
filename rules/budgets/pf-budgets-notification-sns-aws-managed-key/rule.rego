package cdk_preflight

import rego.v1

# AWS Budgets publishes to SNS as itself (budgets.amazonaws.com), and the key policy
# of the AWS managed key alias/aws/sns cannot be changed to let it use the key.
# CreateBudget accepts such a subscriber (measured), so the budget deploys and its
# alerts are never delivered. WARN: doc-only, the failed delivery has not been
# observed (a budget alert fires only when spend crosses the threshold).
_pf_budamk_topic(t) if {
	t in resources_of_type("AWS::SNS::Topic")
	k := resolve(t, "Properties.KmsMasterKeyId")
	is_string(k)
	_pf_amk_alias(k, "sns")
}

violation contains make_diag_full("pf-budgets-notification-sns-aws-managed-key", "WARN", name,
	path,
	sprintf("Notifications go to topic '%s', which is encrypted with the AWS managed key alias/aws/sns; AWS Budgets cannot use that key, so no budget alert is ever delivered", [t]),
	"Leave the topic unencrypted, or encrypt it with a customer managed key whose key policy lets budgets.amazonaws.com use it (kms:GenerateDataKey*, kms:Decrypt)",
	"https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-sns-policy.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	some i, n in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	some j, _ in object.get(n, "Subscribers", [])
	_pf_lit(name, sprintf("Properties.NotificationsWithSubscribers.%d.Subscribers.%d.SubscriptionType", [i, j])) == "SNS"
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Subscribers.%d.Address", [i, j])
	t := resolve(name, path)
	_pf_budamk_topic(t)
}
