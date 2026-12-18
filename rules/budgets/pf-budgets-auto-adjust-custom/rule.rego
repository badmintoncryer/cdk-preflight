package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-auto-adjust-custom", "ERROR", name,
	path,
	sprintf("%s", [msg]),
	"Drop AutoAdjustData and set a BudgetLimit, or use DAILY, MONTHLY, QUARTERLY or ANNUALLY",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_AutoAdjustData.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	path := "Properties.Budget.AutoAdjustData"
	_pf_raw_present(name, path)
	_pf_lit(name, "Properties.Budget.TimeUnit") == "CUSTOM"
	msg := "TimeUnit is CUSTOM and AutoAdjustData is set; CreateBudget fails with \"Unable to create or update custom time unit budget. Auto-adjusting budget parameter is not supported\""
}
