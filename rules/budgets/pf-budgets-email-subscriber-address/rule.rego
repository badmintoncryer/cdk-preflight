package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-email-subscriber-address", "ERROR", name,
	path,
	sprintf("The EMAIL subscriber address '%s' has no '@'; CreateBudget fails with \"EMAIL address is invalid\"", [a]),
	"Write an email address, or use SubscriptionType SNS with a topic ARN",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Subscriber.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	some i, n in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	some j, _ in object.get(n, "Subscribers", [])
	_pf_lit(name, sprintf("Properties.NotificationsWithSubscribers.%d.Subscribers.%d.SubscriptionType", [i, j])) == "EMAIL"
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Subscribers.%d.Address", [i, j])
	a := _pf_lit(name, path)
	is_string(a)
	not contains(a, "@")
}
