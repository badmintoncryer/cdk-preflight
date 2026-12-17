package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-athena-wg-name-max-128", "ERROR", name,
	"Properties.Name",
	sprintf("the workgroup name is %d characters; CreateWorkGroup fails with \"1 validation error detected: Value at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9._-]{1,128}\"", [count(n)]),
	"Shorten the workgroup name to 128 characters or fewer. Name is create-only, so a later rename replaces the workgroup together with its saved queries and query history",
	"https://docs.aws.amazon.com/athena/latest/APIReference/API_CreateWorkGroup.html") if {
	some name in resources_of_type("AWS::Athena::WorkGroup")
	n := _pf_lit(name, "Properties.Name")
	is_string(n)
	count(n) > 128
}
