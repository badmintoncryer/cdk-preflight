package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-auto-adjust-budget-type", "ERROR", name,
	path,
	sprintf("The %s budget sets AutoAdjustData; CreateBudget fails with \"Budget type %s does not support Auto-Adjusting Budgets\"", [t, t]),
	"Drop AutoAdjustData and set a BudgetLimit, or use a COST or USAGE budget",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_AutoAdjustData.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	path := "Properties.Budget.AutoAdjustData"
	_pf_raw_present(name, path)
	t := _pf_lit(name, "Properties.Budget.BudgetType")
	t in {"RI_UTILIZATION", "RI_COVERAGE", "SAVINGS_PLANS_UTILIZATION", "SAVINGS_PLANS_COVERAGE"}
}
