package cdk_preflight

import rego.v1

# The registry schema bounds HealthCheckPort to -1..65535 (-1 being its default),
# but CreateEndpointGroup answers "Invalid HealthCheck Port: 0 expected values are
# between 1 and 65535" for port 0. Only 0 is judged: the handler's treatment of the
# schema default -1 was not measured.
violation contains make_diag_full("pf-ga-health-check-port-min-1", "ERROR", name,
	"Properties.HealthCheckPort",
	sprintf("The endpoint group health-checks port %v; Global Accelerator accepts health check ports from 1 to 65535", [v]),
	"Set HealthCheckPort to the port the endpoints answer health checks on, or leave it out to check the listener port",
	"https://docs.aws.amazon.com/global-accelerator/latest/api/API_CreateEndpointGroup.html") if {
	some name in _pf_galib_groups
	v := _pf_galib_int(_pf_galib_get(name, "HealthCheckPort"))
	v == 0
}
