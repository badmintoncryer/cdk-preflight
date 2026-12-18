package cdk_preflight

import rego.v1

# CreateEndpoint: "Identifiers must begin with a letter; must contain only ASCII
# letters, digits, and hyphens; and must not end with a hyphen or contain two
# consecutive hyphens." Each clause measured by api-probe 2026-12-18 (1cdkpf-p5,
# cdkpf_p8, cdkpf-p7-, cdkpf--p6), and 255 characters taken, 256 refused.
# An empty string is not judged: CloudFormation reads it as omitted and names the
# endpoint itself (bench 2026-12-18 us-east-1: EndpointIdentifier "" -> CREATE_COMPLETE).
_pf_dmsepid_bad(v) if not regex.match(`^[A-Za-z][A-Za-z0-9-]*$`, v)

_pf_dmsepid_bad(v) if endswith(v, "-")

_pf_dmsepid_bad(v) if contains(v, "--")

violation contains make_diag_full("pf-dms-endpoint-identifier-format", "ERROR", name,
	path,
	sprintf("EndpointIdentifier '%s' must begin with a letter, contain only ASCII letters, digits and hyphens, and not end with a hyphen or contain two consecutive hyphens; CreateEndpoint fails with \"is not a valid identifier\"", [v]),
	"Replace underscores and other characters with single hyphens, start with a letter and do not end with a hyphen (for example my-source-db); or leave EndpointIdentifier out and let CloudFormation name the endpoint",
	"https://docs.aws.amazon.com/dms/latest/APIReference/API_CreateEndpoint.html") if {
	some name in resources_of_type("AWS::DMS::Endpoint")
	path := "Properties.EndpointIdentifier"
	v := _pf_lit(name, path)
	is_string(v)
	v != ""
	_pf_dmsepid_bad(v)
}

violation contains make_diag_full("pf-dms-endpoint-identifier-format", "ERROR", name,
	path,
	sprintf("EndpointIdentifier is %d characters long; CreateEndpoint takes at most 255", [count(v)]),
	"Shorten EndpointIdentifier to 255 characters or fewer, or leave it out and let CloudFormation name the endpoint",
	"https://docs.aws.amazon.com/dms/latest/APIReference/API_CreateEndpoint.html") if {
	some name in resources_of_type("AWS::DMS::Endpoint")
	path := "Properties.EndpointIdentifier"
	v := _pf_lit(name, path)
	is_string(v)
	count(v) > 255
}
