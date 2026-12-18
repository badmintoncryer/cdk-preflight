package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-historical-options-forecast", "ERROR", name,
	"Properties.Budget.AutoAdjustData.HistoricalOptions",
	"AutoAdjustType is FORECAST and HistoricalOptions is set; CreateBudget fails with \"historical options cannot be set for forecast auto adjust type\"",
	"Remove HistoricalOptions, or set AutoAdjustType to HISTORICAL",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_AutoAdjustData.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	_pf_lit(name, "Properties.Budget.AutoAdjustData.AutoAdjustType") == "FORECAST"
	_pf_raw_present(name, "Properties.Budget.AutoAdjustData.HistoricalOptions")
}
