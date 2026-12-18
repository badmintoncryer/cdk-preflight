package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-threshold-type-enum", "ERROR", name,
	path,
	sprintf("ThresholdType '%s' is not one of PERCENTAGE, ABSOLUTE_VALUE, FORECASTED_BREACH_IN_DAYS; CreateBudget fails with \"Member must satisfy enum value set\"", [v]),
	"Write ThresholdType in upper case as one of PERCENTAGE, ABSOLUTE_VALUE, FORECASTED_BREACH_IN_DAYS",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Notification.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	some i, _ in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Notification.ThresholdType", [i])
	v := _pf_lit(name, path)
	is_string(v)
	not v in {"PERCENTAGE", "ABSOLUTE_VALUE", "FORECASTED_BREACH_IN_DAYS"}
}
