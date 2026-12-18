package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-historical-options-required", "ERROR", name,
	"Properties.Budget.AutoAdjustData",
	"AutoAdjustType is HISTORICAL but HistoricalOptions is missing; CreateBudget fails with \"please provide Historical Options\"",
	"Add HistoricalOptions with BudgetAdjustmentPeriod (the number of past time units to average)",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_AutoAdjustData.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	_pf_lit(name, "Properties.Budget.AutoAdjustData.AutoAdjustType") == "HISTORICAL"
	not _pf_raw_present(name, "Properties.Budget.AutoAdjustData.HistoricalOptions")
}
