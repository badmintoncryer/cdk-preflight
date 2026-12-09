package cdk_preflight

import rego.v1

# AttributeDefinitions is optional in the registry schema (it is "Required: Conditional"
# in the docs), so a table that leaves it out passes every check before the deploy and
# CreateTable rejects the null list (emulator sweep 2026-12-09, confirmed on AWS).
violation contains make_diag_full("pf-dynamodb-attribute-definitions-required", "ERROR", name,
	"Properties.AttributeDefinitions",
	"The table has a KeySchema but no AttributeDefinitions; the deploy fails with \"An attribute referenced in a KeySchema element is not defined in AttributeDefinitions\"",
	"Declare the type of every key attribute in AttributeDefinitions",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-table.html") if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "KeySchema", "__pf_absent") != "__pf_absent"
	object.get(props, "AttributeDefinitions", "__pf_absent") == "__pf_absent"
}
