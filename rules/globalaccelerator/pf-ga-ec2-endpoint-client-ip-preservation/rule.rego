package cdk_preflight

import rego.v1

# Global Accelerator always preserves the client IP address for EC2 instance
# endpoints, so ClientIPPreservationEnabled: false on an instance endpoint is
# rejected by CreateEndpointGroup ("Client IP Preservation cannot be set to false
# for EC2 instances"). Load balancer and Elastic IP endpoints may turn it off.
violation contains make_diag_full("pf-ga-ec2-endpoint-client-ip-preservation", "ERROR", name,
	sprintf("Properties.EndpointConfigurations.%d.ClientIPPreservationEnabled", [e.index]),
	sprintf("Endpoint %v is an EC2 instance, and Global Accelerator always preserves the client IP address for instance endpoints", [id]),
	"Drop ClientIPPreservationEnabled (or set it to true) for EC2 instance endpoints; only load balancer and Elastic IP endpoints can turn it off",
	"https://docs.aws.amazon.com/global-accelerator/latest/dg/preserve-client-ip-address.html") if {
	some name in _pf_galib_groups
	some e in flatten_list(name, "Properties.EndpointConfigurations")
	id := _pf_galib_oget(e.value, "EndpointId")
	_pf_galib_lit(id)
	regex.match(`^i-[0-9a-f]{8,17}$`, id)
	v := _pf_galib_oget(e.value, "ClientIPPreservationEnabled")
	v in {false, "false"}
}
