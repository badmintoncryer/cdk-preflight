package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-managed-notification-budget-type", "ERROR", name,
	path,
	sprintf("The %s budget has a MANAGED_NOTIFICATION subscriber; CreateBudget fails with \"MANAGED_NOTIFICATION subscriber type is only supported on [SPEND_LIMIT, ADVANCE_PAY] budgets\"", [t]),
	"Use SubscriptionType SNS or EMAIL",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Subscriber.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	t := _pf_lit(name, "Properties.Budget.BudgetType")
	is_string(t)
	not t in {"SPEND_LIMIT", "ADVANCE_PAY"}
	some i, n in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	some j, _ in object.get(n, "Subscribers", [])
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Subscribers.%d.SubscriptionType", [i, j])
	_pf_lit(name, path) == "MANAGED_NOTIFICATION"
}
