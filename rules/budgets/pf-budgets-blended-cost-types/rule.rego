package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-blended-cost-types", "ERROR", name,
	path,
	sprintf("CostTypes sets UseBlended and %s to true; CreateBudget fails with \"includeDiscount and useAmortized should be false if useBlended is true for cost budget\"", [k]),
	"Set the other flag to false (or leave it out), or drop UseBlended",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_CostTypes.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	_pf_lit(name, "Properties.Budget.BudgetType") == "COST"
	_pf_lit(name, "Properties.Budget.CostTypes.UseBlended") == true
	some k in ["IncludeDiscount", "UseAmortized"]
	path := sprintf("Properties.Budget.CostTypes.%s", [k])
	_pf_lit(name, path) == true
}
