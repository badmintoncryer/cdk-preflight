package cdk_preflight

import rego.v1

# BillingMode is a plain string in the registry schema (no enum); CreateTable rejects
# anything but the two upper-case values (emulator sweep 2026-12-09, confirmed on AWS).
violation contains make_diag_full("pf-dynamodb-billing-mode-value", "ERROR", name,
	"Properties.BillingMode",
	sprintf("BillingMode '%s' is not a billing mode; CreateTable accepts only PROVISIONED or PAY_PER_REQUEST (upper case)", [m]),
	"Use PROVISIONED or PAY_PER_REQUEST",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-table.html") if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	m := _pf_lit(name, "Properties.BillingMode")
	is_string(m)
	not m in {"PROVISIONED", "PAY_PER_REQUEST"}
}
