package cdk_preflight

import rego.v1

# CreateServer refuses EndpointDetails on a PUBLIC server ("EndpointDetails invalid for PUBLIC endpoints").
violation contains make_diag_full("pf-transfer-endpoint-details-public", "ERROR", name,
	"Properties.EndpointDetails",
	"EndpointDetails is set while EndpointType is PUBLIC; CreateServer fails with \"EndpointDetails invalid for PUBLIC endpoints\"",
	"Set EndpointType to VPC to host the endpoint in the VPC those details name, or drop EndpointDetails for a public endpoint",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateServer.html") if {
	some name in resources_of_type("AWS::Transfer::Server")
	_pf_lit(name, "Properties.EndpointType") == "PUBLIC"
	ed := _pf_transferlib_props(name).EndpointDetails
	is_object(ed)
	not ed.__conditional
}
