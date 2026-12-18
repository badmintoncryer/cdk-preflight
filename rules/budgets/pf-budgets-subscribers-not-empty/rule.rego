package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-subscribers-not-empty", "ERROR", name,
	path,
	sprintf("Notification %d has an empty Subscribers list; CreateBudget needs at least one subscriber", [i]),
	"Add a subscriber (an SNS topic ARN or an email address), or remove the notification",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_NotificationWithSubscribers.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	some i, n in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Subscribers", [i])
	s := input.resources[name].properties.NotificationsWithSubscribers[i].Subscribers
	is_array(s)
	count(s) == 0
}
