package cdk_preflight

import rego.v1

# The registry schema lets a listener port be 0 (Port: minimum 0), but
# CreateListener validates PortRange.FromPort and ToPort against a minimum of 1,
# so a range that starts or ends at port 0 never reaches the accelerator.
violation contains make_diag_full("pf-ga-listener-port-range-min-1", "ERROR", name,
	sprintf("Properties.PortRanges.%d.%s", [r.index, k]),
	sprintf("The listener port range sets %v to %v; Global Accelerator listener ports run from 1 to 65535", [k, v]),
	"Start the range at port 1 or above; port 0 is not a port a listener can accept",
	"https://docs.aws.amazon.com/global-accelerator/latest/api/API_PortRange.html") if {
	some name in _pf_galib_listeners
	some r in flatten_list(name, "Properties.PortRanges")
	some k in ["FromPort", "ToPort"]
	v := _pf_galib_int(_pf_galib_oget(r.value, k))
	v < 1
}
