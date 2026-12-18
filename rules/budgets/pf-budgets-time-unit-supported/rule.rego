package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-time-unit-supported", "ERROR", name,
	path,
	sprintf("TimeUnit '%s' is not DAILY, MONTHLY, QUARTERLY, ANNUALLY or CUSTOM; CreateBudget refuses it (WEEKLY: \"Budget time unit [WEEKLY] is not valid\"; other spellings fail the enum check)", [v]),
	"Use DAILY, MONTHLY, QUARTERLY or ANNUALLY (or CUSTOM with a TimePeriod), in upper case",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Budget.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	path := "Properties.Budget.TimeUnit"
	v := _pf_lit(name, path)
	is_string(v)
	not v in {"DAILY", "MONTHLY", "QUARTERLY", "ANNUALLY", "CUSTOM"}
}
