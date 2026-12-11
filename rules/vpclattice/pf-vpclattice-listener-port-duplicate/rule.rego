package cdk_preflight

import rego.v1

# CreateListener rejects a second listener on a port the service already
# listens on ("Port 443 is occupied"). Only resources in one template that name
# the same ServiceIdentifier (the same logical id or the same literal) are
# compared. The first block compares explicit values; the second fills an
# omitted Port with the protocol default (HTTP 80, HTTPS 443, as
# CreateListener does), when at least one of the pair omits it.
violation contains make_diag_full("pf-vpclattice-listener-port-duplicate", "ERROR", name,
	"Properties.Port",
	sprintf("Listener Port %v is already used by '%s' under the same ServiceIdentifier; the create fails with \"Port 443 is occupied\"", [v, other]),
	"Give each listener of the service its own Port",
	"https://docs.aws.amazon.com/vpc-lattice/latest/APIReference/API_CreateListener.html") if {
	some name in resources_of_type("AWS::VpcLattice::Listener")
	p := resolve(name, "Properties.ServiceIdentifier")
	is_string(p)
	v := resolve(name, "Properties.Port")
	_pf_vpcl_lit(v)
	some other in resources_of_type("AWS::VpcLattice::Listener")
	other < name
	resolve(other, "Properties.ServiceIdentifier") == p
	resolve(other, "Properties.Port") == v
}

violation contains make_diag_full("pf-vpclattice-listener-port-duplicate", "ERROR", name,
	"Properties.Port",
	sprintf("Listener '%s' and '%s' both end up on port %v under the same ServiceIdentifier (an omitted Port is the protocol default: HTTP 80, HTTPS 443); the create fails with \"Port %v is occupied\"", [other, name, v, v]),
	"Give each listener of the service its own Port; write it out when the protocol default would collide",
	"https://docs.aws.amazon.com/vpc-lattice/latest/APIReference/API_CreateListener.html") if {
	some name in resources_of_type("AWS::VpcLattice::Listener")
	p := resolve(name, "Properties.ServiceIdentifier")
	is_string(p)
	v := _pf_vpcl_listener_port(name)
	some other in resources_of_type("AWS::VpcLattice::Listener")
	other != name
	resolve(other, "Properties.ServiceIdentifier") == p
	_pf_vpcl_listener_port(other) == v
	not _pf_vpcl_has(name, "Properties.Port")
	_pf_vpcl_port_pair_once(name, other)
}

# Report a pair of two omitted Ports once (on the later logical id).
_pf_vpcl_port_pair_once(_, other) if _pf_vpcl_has(other, "Properties.Port")

_pf_vpcl_port_pair_once(name, other) if other < name

# The port a listener ends up on: the literal Port, or the protocol default
# when Port is omitted (API_CreateListener: "For HTTP, the default is 80. For
# HTTPS, the default is 443.").
_pf_vpcl_listener_port(name) := n if {
	n := _pf_tonum(_pf_lit(name, "Properties.Port"))
}

_pf_vpcl_listener_port(name) := n if {
	not _pf_vpcl_has(name, "Properties.Port")
	n := _pf_vpcl_default_port[_pf_lit(name, "Properties.Protocol")]
}

_pf_vpcl_default_port := {"HTTP": 80, "HTTPS": 443}
