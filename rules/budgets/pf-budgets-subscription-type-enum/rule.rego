package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-subscription-type-enum", "ERROR", name,
	path,
	sprintf("SubscriptionType '%s' is not one of SNS, EMAIL, MANAGED_NOTIFICATION; CreateBudget fails with \"Member must satisfy enum value set\"", [v]),
	"Write SubscriptionType in upper case as one of SNS, EMAIL, MANAGED_NOTIFICATION",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Subscriber.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	some i, n in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	some j, _ in object.get(n, "Subscribers", [])
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Subscribers.%d.SubscriptionType", [i, j])
	v := _pf_lit(name, path)
	is_string(v)
	not v in {"SNS", "EMAIL", "MANAGED_NOTIFICATION"}
}
