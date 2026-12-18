package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-utilization-limit-100", "ERROR", name,
	path,
	sprintf("The %s budget has BudgetLimit.Amount %v; CreateBudget fails with \"budget limit for %s budget must be 100\" (the target goes in the notifications)", [t, a, t]),
	"Set BudgetLimit to Amount 100, Unit PERCENTAGE, and put the utilization or coverage target in the notification Threshold",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Budget.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	t := _pf_lit(name, "Properties.Budget.BudgetType")
	t in {"RI_UTILIZATION", "RI_COVERAGE", "SAVINGS_PLANS_UTILIZATION", "SAVINGS_PLANS_COVERAGE"}
	path := "Properties.Budget.BudgetLimit.Amount"
	a := _pf_tonum(_pf_lit(name, path))
	a != 100
}
