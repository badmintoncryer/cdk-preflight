package cdk_preflight

import rego.v1

# The registry schema only types EndpointId as a string, so an empty one is
# schema-clean; CreateEndpointGroup answers "EndpointConfiguration endpointId must
# not be null or empty."
violation contains make_diag_full("pf-ga-endpoint-id-not-empty", "ERROR", name,
	sprintf("Properties.EndpointConfigurations.%d.EndpointId", [e.index]),
	"The endpoint configuration has an empty EndpointId; every endpoint of an endpoint group needs an id",
	"Set EndpointId to the load balancer ARN, Elastic IP allocation id or EC2 instance id, or remove the empty entry",
	"https://docs.aws.amazon.com/global-accelerator/latest/api/API_EndpointConfiguration.html") if {
	some name in _pf_galib_groups
	some e in flatten_list(name, "Properties.EndpointConfigurations")
	_pf_galib_oget(e.value, "EndpointId") == ""
}
