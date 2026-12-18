package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-custom-needs-end", "ERROR", name,
	"Properties.Budget.TimePeriod",
	"TimeUnit is CUSTOM but TimePeriod.End is missing; CreateBudget fails with \"An end date is required for custom budget time periods\"",
	"Add TimePeriod with Start and End",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_TimePeriod.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	_pf_lit(name, "Properties.Budget.TimeUnit") == "CUSTOM"
	not _pf_raw_present(name, "Properties.Budget.TimePeriod.End")
}
