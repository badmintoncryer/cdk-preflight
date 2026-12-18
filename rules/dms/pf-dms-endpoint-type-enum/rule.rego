package cdk_preflight

import rego.v1

# CreateEndpoint takes EndpointType in lower case only: "SOURCE" is refused
# (api-probe 2026-12-18). The registry schema leaves EndpointType an open string.
violation contains make_diag_full("pf-dms-endpoint-type-enum", "ERROR", name,
	path,
	sprintf("EndpointType '%s' is not 'source' or 'target'; CreateEndpoint fails with \"EndpointType %s is invalid.\"", [v, v]),
	"Write EndpointType as 'source' or 'target', in lower case",
	"https://docs.aws.amazon.com/dms/latest/APIReference/API_CreateEndpoint.html") if {
	some name in resources_of_type("AWS::DMS::Endpoint")
	path := "Properties.EndpointType"
	v := _pf_lit(name, path)
	is_string(v)
	not v in {"source", "target"}
}
