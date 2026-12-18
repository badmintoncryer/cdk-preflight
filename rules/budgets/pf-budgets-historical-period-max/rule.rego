package cdk_preflight

import rego.v1

_pf_budhp_max := {"DAILY": 60, "MONTHLY": 12, "QUARTERLY": 4, "ANNUALLY": 1}

violation contains make_diag_full("pf-budgets-historical-period-max", "ERROR", name,
	path,
	sprintf("BudgetAdjustmentPeriod %v is above the maximum of %v for a %s budget; CreateBudget refuses it (\"an adjustmentPeriod of %v is above the maximum value of %v\")", [p, m, tu, p, m]),
	sprintf("Set BudgetAdjustmentPeriod to %v or less, or change TimeUnit", [m]),
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_HistoricalOptions.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	tu := _pf_lit(name, "Properties.Budget.TimeUnit")
	m := _pf_budhp_max[tu]
	path := "Properties.Budget.AutoAdjustData.HistoricalOptions.BudgetAdjustmentPeriod"
	p := _pf_tonum(_pf_lit(name, path))
	p > m
}
