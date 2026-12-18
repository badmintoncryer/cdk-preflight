package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-comparison-operator-enum", "ERROR", name,
	path,
	sprintf("ComparisonOperator '%s' is not one of GREATER_THAN, LESS_THAN, EQUAL_TO; CreateBudget fails with \"Member must satisfy enum value set\"", [v]),
	"Write ComparisonOperator in upper case as one of GREATER_THAN, LESS_THAN, EQUAL_TO",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Notification.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	some i, _ in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Notification.ComparisonOperator", [i])
	v := _pf_lit(name, path)
	is_string(v)
	not v in {"GREATER_THAN", "LESS_THAN", "EQUAL_TO"}
}
