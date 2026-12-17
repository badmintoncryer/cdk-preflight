package cdk_preflight

import rego.v1

# CreateServer refuses AS2 on a public endpoint, which is also the default when EndpointType is
# omitted ("AS2 protocol unsupported for EndpointType PUBLIC").
violation contains make_diag_full("pf-transfer-as2-endpoint-vpc", "ERROR", name,
	"Properties.EndpointType",
	sprintf("Protocols includes AS2 with EndpointType PUBLIC%s; CreateServer fails with \"AS2 protocol unsupported for EndpointType PUBLIC\"", [how]),
	"Set EndpointType to VPC with EndpointDetails (VpcId and SubnetIds, plus AddressAllocationIds so partners on the internet can reach it)",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateServer.html") if {
	some name in resources_of_type("AWS::Transfer::Server")
	"AS2" in _pf_transferlib_protocols(name)
	_pf_transferlib_endpoint(name) == "PUBLIC"
	how := _pf_transferas2ep_how(name)
}

_pf_transferas2ep_how(name) := " (the default, EndpointType is omitted)" if _pf_transferlib_absent(name, "EndpointType")

_pf_transferas2ep_how(name) := "" if not _pf_transferlib_absent(name, "EndpointType")
