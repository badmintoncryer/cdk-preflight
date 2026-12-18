package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-name-length", "ERROR", name,
	path,
	sprintf("BudgetName has %d characters; CreateBudget allows at most 100 (\"Member must have length less than or equal to 100\")", [n]),
	"Shorten BudgetName to 100 characters or fewer",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Budget.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	path := "Properties.Budget.BudgetName"
	v := _pf_lit(name, path)
	is_string(v)
	n := count(v)
	n > 100
}
