package cdk_preflight

import rego.v1

# A table key schema whose HASH and RANGE elements name the same attribute. The shape
# check (pf-dynamodb-key-schema-shape) only looks at the key types; CreateTable rejects
# this one too (emulator sweep 2026-12-09, confirmed on AWS).
violation contains make_diag_full("pf-dynamodb-key-schema-same-attribute", "ERROR", name,
	"Properties.KeySchema",
	sprintf("The HASH and RANGE keys both name attribute '%s'; CreateTable rejects a key schema that uses one attribute twice", [a]),
	"Give the sort key (RANGE) its own attribute, or drop it",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-table.html") if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	some h in flatten_list(name, "Properties.KeySchema")
	some r in flatten_list(name, "Properties.KeySchema")
	_pf_lit(name, sprintf("Properties.KeySchema.%d.KeyType", [h.index])) == "HASH"
	_pf_lit(name, sprintf("Properties.KeySchema.%d.KeyType", [r.index])) == "RANGE"
	a := _pf_lit(name, sprintf("Properties.KeySchema.%d.AttributeName", [h.index]))
	is_string(a)
	_pf_lit(name, sprintf("Properties.KeySchema.%d.AttributeName", [r.index])) == a
}
