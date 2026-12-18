package cdk_preflight

import rego.v1

_pf_budle_keys := ["BudgetLimit", "PlannedBudgetLimits", "AutoAdjustData"]

violation contains make_diag_full("pf-budgets-limit-exclusive", "ERROR", name,
	"Properties.Budget",
	sprintf("The budget sets %s together; CreateBudget fails with \"please provide only one of the followings: Budget Limit/ Planned Budget Limit/ Auto Adjust Data\"", [concat(" and ", given)]),
	"Keep only one of BudgetLimit, PlannedBudgetLimits and AutoAdjustData",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Budget.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	given := [k | some k in _pf_budle_keys; _pf_raw_present(name, sprintf("Properties.Budget.%s", [k]))]
	count(given) > 1
}
