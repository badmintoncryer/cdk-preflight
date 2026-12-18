package cdk_preflight

import rego.v1

_pf_budlr_has(name) if _pf_raw_present(name, "Properties.Budget.BudgetLimit")

_pf_budlr_has(name) if _pf_raw_present(name, "Properties.Budget.PlannedBudgetLimits")

_pf_budlr_has(name) if _pf_raw_present(name, "Properties.Budget.AutoAdjustData")

violation contains make_diag_full("pf-budgets-limit-required", "ERROR", name,
	"Properties.Budget",
	sprintf("The %s budget has no BudgetLimit, PlannedBudgetLimits or AutoAdjustData; CreateBudget fails with \"please provide one of the followings: Budget Limit/ Planned Budget Limit/ Auto Adjust Data\"", [t]),
	"Add a BudgetLimit (Amount and Unit), PlannedBudgetLimits, or AutoAdjustData",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Budget.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	t := _pf_lit(name, "Properties.Budget.BudgetType")
	t in {"COST", "USAGE"}
	_pf_raw_present(name, "Properties.Budget")
	not _pf_budlr_has(name)
}
