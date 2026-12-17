package cdk_preflight

import rego.v1

# A port override maps one listener port to one endpoint port, so an endpoint group
# that lists the same ListenerPort twice is rejected by CreateEndpointGroup
# ("Duplicate listener port in PortOverride"). Each entry is schema-clean alone.
violation contains make_diag_full("pf-ga-port-override-listener-port-unique", "ERROR", name,
	sprintf("Properties.PortOverrides.%d.ListenerPort", [o2.index]),
	sprintf("Listener port %v already has a port override (entry %v); an endpoint group overrides each listener port at most once", [lp, o1.index]),
	"Keep one port override per listener port, and drop or merge the duplicate",
	"https://docs.aws.amazon.com/global-accelerator/latest/api/API_CreateEndpointGroup.html") if {
	some name in _pf_galib_groups
	some o1 in flatten_list(name, "Properties.PortOverrides")
	some o2 in flatten_list(name, "Properties.PortOverrides")
	o1.index < o2.index
	lp := _pf_galib_int(_pf_galib_oget(o1.value, "ListenerPort"))
	lp == _pf_galib_int(_pf_galib_oget(o2.value, "ListenerPort"))
}
