package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-budget-type-enum", "ERROR", name,
	path,
	sprintf("BudgetType '%s' is not one of USAGE, COST, RI_UTILIZATION, RI_COVERAGE, SAVINGS_PLANS_UTILIZATION, SAVINGS_PLANS_COVERAGE, SPEND_LIMIT; CreateBudget fails with \"failed to satisfy constraint: Member must satisfy enum value set\"", [v]),
	"Write BudgetType in upper case as one of USAGE, COST, RI_UTILIZATION, RI_COVERAGE, SAVINGS_PLANS_UTILIZATION, SAVINGS_PLANS_COVERAGE",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Budget.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	path := "Properties.Budget.BudgetType"
	v := _pf_lit(name, path)
	is_string(v)
	not v in {"USAGE", "COST", "RI_UTILIZATION", "RI_COVERAGE", "SAVINGS_PLANS_UTILIZATION", "SAVINGS_PLANS_COVERAGE", "SPEND_LIMIT"}
}
