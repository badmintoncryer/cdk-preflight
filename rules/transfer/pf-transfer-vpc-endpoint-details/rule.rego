package cdk_preflight

import rego.v1

# CreateServer refuses EndpointType VPC without EndpointDetails ("EndpointDetails required for VPC");
# the registry schema leaves EndpointDetails optional.
violation contains make_diag_full("pf-transfer-vpc-endpoint-details", "ERROR", name,
	"Properties.EndpointDetails",
	"EndpointType is VPC but EndpointDetails is not set; CreateServer fails with \"EndpointDetails required for VPC\"",
	"Add EndpointDetails with the VpcId and the SubnetIds to place the endpoint in (and AddressAllocationIds to make it reachable from the internet), or set EndpointType to PUBLIC",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateServer.html") if {
	some name in resources_of_type("AWS::Transfer::Server")
	_pf_lit(name, "Properties.EndpointType") == "VPC"
	_pf_transferlib_absent(name, "EndpointDetails")
}
