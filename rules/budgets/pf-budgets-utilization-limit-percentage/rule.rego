package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-utilization-limit-percentage", "ERROR", name,
	path,
	sprintf("The %s budget has BudgetLimit.Unit '%s'; CreateBudget fails with \"%s is not in %s budgetLimit supported unit set: [ PERCENTAGE ]\"", [t, u, u, t]),
	"Set BudgetLimit.Unit to PERCENTAGE (with Amount 100)",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Budget.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	t := _pf_lit(name, "Properties.Budget.BudgetType")
	t in {"RI_UTILIZATION", "RI_COVERAGE", "SAVINGS_PLANS_UTILIZATION", "SAVINGS_PLANS_COVERAGE"}
	path := "Properties.Budget.BudgetLimit.Unit"
	u := _pf_lit(name, path)
	is_string(u)
	u != "PERCENTAGE"
}
