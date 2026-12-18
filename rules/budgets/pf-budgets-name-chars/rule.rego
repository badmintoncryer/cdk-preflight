package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-name-chars", "ERROR", name,
	path,
	sprintf("BudgetName '%s' contains ':' or '\\\\'; CreateBudget fails with \"at 'budget.budgetName' failed to satisfy constraint: Member must satisfy regular expression pattern\"", [v]),
	"Remove ':' and '\\\\' from BudgetName",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Budget.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	path := "Properties.Budget.BudgetName"
	v := _pf_lit(name, path)
	is_string(v)
	regex.match(`[:\\]`, v)
}
