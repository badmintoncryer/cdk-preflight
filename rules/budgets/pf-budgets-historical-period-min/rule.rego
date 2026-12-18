package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-historical-period-min", "ERROR", name,
	path,
	sprintf("BudgetAdjustmentPeriod is %v; CreateBudget needs at least 1", [p]),
	"Set BudgetAdjustmentPeriod to 1 or more",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_HistoricalOptions.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	path := "Properties.Budget.AutoAdjustData.HistoricalOptions.BudgetAdjustmentPeriod"
	p := _pf_tonum(_pf_lit(name, path))
	p < 1
}
