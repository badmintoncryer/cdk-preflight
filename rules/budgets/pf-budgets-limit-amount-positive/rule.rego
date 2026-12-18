package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-limit-amount-positive", "ERROR", name,
	path,
	sprintf("BudgetLimit.Amount is %v; CreateBudget fails with \"budget limit must be larger than 0\" (a negative amount fails its pattern)", [a]),
	"Set BudgetLimit.Amount to a positive number",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Budget.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	path := "Properties.Budget.BudgetLimit.Amount"
	a := _pf_tonum(_pf_lit(name, path))
	a <= 0
}
