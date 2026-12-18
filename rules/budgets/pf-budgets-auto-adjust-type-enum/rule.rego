package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-auto-adjust-type-enum", "ERROR", name,
	path,
	sprintf("AutoAdjustType '%s' is not HISTORICAL or FORECAST; CreateBudget fails with \"Member must satisfy enum value set: [HISTORICAL, FORECAST]\"", [v]),
	"Set AutoAdjustType to HISTORICAL or FORECAST (upper case)",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_AutoAdjustData.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	path := "Properties.Budget.AutoAdjustData.AutoAdjustType"
	v := _pf_lit(name, path)
	is_string(v)
	not v in {"HISTORICAL", "FORECAST"}
}
