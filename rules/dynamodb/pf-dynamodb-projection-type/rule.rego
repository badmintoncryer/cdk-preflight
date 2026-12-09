package cdk_preflight

import rego.v1

# ProjectionType is a plain string in the registry schema (no enum), so neither the
# bundled engine nor CloudFormation's pre-deploy validation stops a misspelt or
# lower-case value, or a Projection that leaves the type out. CreateTable rejects both
# (emulator sweep 2026-12-09, confirmed on AWS).

_pf_ddbpt_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-projection.html"

violation contains make_diag_full("pf-dynamodb-projection-type", "ERROR", name,
	sprintf("Properties.%s.%d.Projection.ProjectionType", [prop, ix.index]),
	sprintf("%s '%s' has ProjectionType '%s'; CreateTable accepts only ALL, KEYS_ONLY or INCLUDE (upper case)", [prop, iname, t]),
	"Use ALL, KEYS_ONLY or INCLUDE",
	_pf_ddbpt_url) if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	some prop in ["GlobalSecondaryIndexes", "LocalSecondaryIndexes"]
	some ix in flatten_list(name, sprintf("Properties.%s", [prop]))
	t := _pf_lit(name, sprintf("Properties.%s.%d.Projection.ProjectionType", [prop, ix.index]))
	is_string(t)
	not t in {"ALL", "KEYS_ONLY", "INCLUDE"}
	iname := object.get(ix.value, "IndexName", "<unnamed>")
}

violation contains make_diag_full("pf-dynamodb-projection-type", "ERROR", name,
	sprintf("Properties.%s.%d.Projection", [prop, ix.index]),
	sprintf("%s '%s' has a Projection without ProjectionType; CreateTable fails with \"Unknown ProjectionType: null\"", [prop, iname]),
	"Set ProjectionType to ALL, KEYS_ONLY or INCLUDE",
	_pf_ddbpt_url) if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	some prop in ["GlobalSecondaryIndexes", "LocalSecondaryIndexes"]
	some ix in flatten_list(name, sprintf("Properties.%s", [prop]))
	path := sprintf("Properties.%s.%d.Projection", [prop, ix.index])
	_pf_lit_container(name, path)
	not _pf_raw_present(name, sprintf("%s.ProjectionType", [path]))
	iname := object.get(ix.value, "IndexName", "<unnamed>")
}
