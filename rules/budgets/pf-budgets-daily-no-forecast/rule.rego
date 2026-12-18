package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-daily-no-forecast", "ERROR", name,
	path,
	"The DAILY budget has a FORECASTED notification; CreateBudget fails with \"DAILY budget only supports notification type as ACTUAL\"",
	"Use NotificationType ACTUAL, or a MONTHLY, QUARTERLY or ANNUALLY budget",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Notification.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	_pf_lit(name, "Properties.Budget.TimeUnit") == "DAILY"
	some i, _ in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Notification.NotificationType", [i])
	_pf_lit(name, path) == "FORECASTED"
}
