package cdk_preflight

import rego.v1

# The registry schema types Type as a bare string; the API takes the enum
# OpenApi3 | JSONSchemaDraft4, case-sensitively. Measured 2026-12-18, us-east-1,
# AWS::EventSchemas::Schema: Type OPENAPI3 gives "Invalid schema type: OPENAPI3.
# Schema type must be one of: [OpenApi3 JSONSchemaDraft4]." An empty string is
# left alone (not measured).
violation contains make_diag_full("pf-eventschemas-schema-type", "ERROR", name,
	"Properties.Type",
	sprintf("Type '%s' is not OpenApi3 or JSONSchemaDraft4 (the match is case-sensitive); CreateSchema fails with \"Invalid schema type: %s. Schema type must be one of: [OpenApi3 JSONSchemaDraft4].\"", [t, t]),
	"Set Type to OpenApi3 or JSONSchemaDraft4, spelled exactly so",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-eventschemas-schema.html") if {
	some name in resources_of_type("AWS::EventSchemas::Schema")
	t := _pf_lit(name, "Properties.Type")
	is_string(t)
	t != ""
	not t in {"OpenApi3", "JSONSchemaDraft4"}
}
