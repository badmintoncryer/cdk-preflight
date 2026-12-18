package cdk_preflight

import rego.v1

# The registry schema types RegistryName as a bare string, and the API model
# leaves it unconstrained (it is a URI path element), so neither the engine nor
# CloudFormation's validation sees the service's own checks. Measured
# 2026-12-18, us-east-1, AWS::EventSchemas::Registry: a 65-character name gives
# "Parameter RegistryName length can not exceed 64 characters" (64 deploys) and
# a name with a space gives "Unsupported operation."; schemas:CreateRegistry
# the same day answers "Unsupported operation." for '@', ':', '#', '+' and
# non-ASCII letters too. Letters, digits, '.', '-' and '_' are accepted (the
# bench names use them). An empty string is left alone (not measured).
_pf_schregfmt_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-eventschemas-registry.html"

_pf_schregfmt_name(name) := n if {
	n := _pf_lit(name, "Properties.RegistryName")
	is_string(n)
}

violation contains make_diag_full("pf-eventschemas-registry-name-format", "ERROR", name,
	"Properties.RegistryName",
	sprintf("RegistryName is %d characters; CreateRegistry fails with \"Parameter RegistryName length can not exceed 64 characters\"", [count(n)]),
	"Shorten the registry name to 64 characters or fewer",
	_pf_schregfmt_url) if {
	some name in resources_of_type("AWS::EventSchemas::Registry")
	n := _pf_schregfmt_name(name)
	count(n) > 64
}

violation contains make_diag_full("pf-eventschemas-registry-name-format", "ERROR", name,
	"Properties.RegistryName",
	sprintf("RegistryName '%s' has characters outside letters, digits, '.', '-' and '_'; CreateRegistry fails with \"Unsupported operation.\"", [n]),
	"Use letters, digits, '.', '-' and '_' in the registry name",
	_pf_schregfmt_url) if {
	some name in resources_of_type("AWS::EventSchemas::Registry")
	n := _pf_schregfmt_name(name)
	n != ""
	not regex.match(`^[A-Za-z0-9._-]+$`, n)
}
