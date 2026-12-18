package cdk_preflight

import rego.v1

# The registry schemas type Description as a bare string; the API caps it at 256
# characters for registries, schemas and discoverers alike, and answers a longer
# one only with "Malformed request.". Measured 2026-12-18, us-east-1, one fail
# template per resource type (see meta.yaml).
violation contains make_diag_full("pf-eventschemas-description-length", "ERROR", name,
	"Properties.Description",
	sprintf("Description is %d characters; the EventBridge Schemas API accepts at most 256 and the create call fails with \"Malformed request.\"", [count(d)]),
	"Shorten the description to 256 characters or fewer",
	"https://docs.aws.amazon.com/eventbridge/latest/schema-reference/") if {
	some ty in {"AWS::EventSchemas::Registry", "AWS::EventSchemas::Schema", "AWS::EventSchemas::Discoverer"}
	some name in resources_of_type(ty)
	d := _pf_lit(name, "Properties.Description")
	is_string(d)
	count(d) > 256
}
