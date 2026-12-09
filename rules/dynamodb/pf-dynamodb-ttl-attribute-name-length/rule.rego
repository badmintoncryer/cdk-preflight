package cdk_preflight

import rego.v1

# UpdateTimeToLive takes an AttributeName of 1 to 255 characters. The registry schema has
# no length bounds, and pf-dynamodb-ttl-attribute-required only covers an omitted name.
# Only TTL being enabled sends the name, so a disabled specification is not judged.

_pf_ddbtal_url := "https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TimeToLiveSpecification.html"

violation contains make_diag_full("pf-dynamodb-ttl-attribute-name-length", "ERROR", name,
	"Properties.TimeToLiveSpecification.AttributeName",
	"TimeToLiveSpecification enables TTL with an empty AttributeName; UpdateTimeToLive requires 1 to 255 characters",
	"Name the timestamp attribute the table expires on",
	_pf_ddbtal_url) if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	_pf_lit(name, "Properties.TimeToLiveSpecification.Enabled") == true
	_pf_lit(name, "Properties.TimeToLiveSpecification.AttributeName") == ""
}

violation contains make_diag_full("pf-dynamodb-ttl-attribute-name-length", "ERROR", name,
	"Properties.TimeToLiveSpecification.AttributeName",
	sprintf("TimeToLiveSpecification.AttributeName is %d characters; UpdateTimeToLive allows at most 255", [count(a)]),
	"Use a shorter attribute name for the expiry timestamp",
	_pf_ddbtal_url) if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	_pf_lit(name, "Properties.TimeToLiveSpecification.Enabled") == true
	a := _pf_lit(name, "Properties.TimeToLiveSpecification.AttributeName")
	is_string(a)
	count(a) > 255
}
