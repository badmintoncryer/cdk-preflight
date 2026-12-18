package cdk_preflight

import rego.v1

# The registry schema types SchemaName as a bare string and the API model leaves
# it unconstrained (a URI path element). Measured 2026-12-18, us-east-1,
# AWS::EventSchemas::Schema: a name with a space gives "Parameter SchemaName
# doesn't match pattern ^[a-zA-Z0-9_\.\-\@]+$" and a 386-character name gives
# "Parameter SchemaName length can not exceed 385 characters" (385 deploys).
# An empty string is left alone: whether CloudFormation then generates a name
# was not measured.
_pf_schnamefmt_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-eventschemas-schema.html"

_pf_schnamefmt_name(name) := n if {
	n := _pf_lit(name, "Properties.SchemaName")
	is_string(n)
	n != ""
}

violation contains make_diag_full("pf-eventschemas-schema-name-format", "ERROR", name,
	"Properties.SchemaName",
	sprintf("SchemaName '%s' has characters outside [a-zA-Z0-9_.-@]; CreateSchema fails with \"Parameter SchemaName doesn't match pattern ^[a-zA-Z0-9_\\.\\-\\@]+$\"", [n]),
	"Use only letters, digits, '_', '.', '-' and '@' in the schema name",
	_pf_schnamefmt_url) if {
	some name in resources_of_type("AWS::EventSchemas::Schema")
	n := _pf_schnamefmt_name(name)
	not regex.match(`^[a-zA-Z0-9_.\-@]+$`, n)
}

violation contains make_diag_full("pf-eventschemas-schema-name-format", "ERROR", name,
	"Properties.SchemaName",
	sprintf("SchemaName is %d characters; CreateSchema fails with \"Parameter SchemaName length can not exceed 385 characters\"", [count(n)]),
	"Shorten the schema name to 385 characters or fewer",
	_pf_schnamefmt_url) if {
	some name in resources_of_type("AWS::EventSchemas::Schema")
	n := _pf_schnamefmt_name(name)
	count(n) > 385
}
