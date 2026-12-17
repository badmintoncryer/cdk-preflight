package cdk_preflight

import rego.v1

# The registry schema lets a port override's EndpointPort be 0 (Port: minimum 0),
# but CreateEndpointGroup validates PortOverride.EndpointPort against a minimum
# of 1, so an override that redirects traffic to port 0 is rejected.
violation contains make_diag_full("pf-ga-port-override-endpoint-port-min-1", "ERROR", name,
	sprintf("Properties.PortOverrides.%d.EndpointPort", [o.index]),
	sprintf("The port override sends listener traffic to endpoint port %v; endpoint ports run from 1 to 65535", [ep]),
	"Set EndpointPort to the port the endpoint listens on, 1 or above",
	"https://docs.aws.amazon.com/global-accelerator/latest/api/API_PortOverride.html") if {
	some name in _pf_galib_groups
	some o in flatten_list(name, "Properties.PortOverrides")
	ep := _pf_galib_int(_pf_galib_oget(o.value, "EndpointPort"))
	ep < 1
}
