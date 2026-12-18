package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-one-sns-subscriber", "ERROR", name,
	path,
	sprintf("Notification %d has %d SNS subscribers; CreateBudget fails with \"one notification can only have 1 subscribers with type of SNS\" (the same topic twice counts too)", [i, c]),
	"Keep one SNS subscriber per notification and fan out with SNS subscriptions on that topic",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_NotificationWithSubscribers.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	some i, n in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Subscribers", [i])
	c := count([j | some j, _ in object.get(n, "Subscribers", []); _pf_lit(name, sprintf("%s.%d.SubscriptionType", [path, j])) == "SNS"])
	c > 1
}
