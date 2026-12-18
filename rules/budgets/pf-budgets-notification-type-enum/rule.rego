package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-notification-type-enum", "ERROR", name,
	path,
	sprintf("NotificationType '%s' is not one of ACTUAL, FORECASTED; CreateBudget fails with \"Member must satisfy enum value set\"", [v]),
	"Write NotificationType in upper case as one of ACTUAL, FORECASTED",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Notification.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	some i, _ in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Notification.NotificationType", [i])
	v := _pf_lit(name, path)
	is_string(v)
	not v in {"ACTUAL", "FORECASTED"}
}
