package cdk_preflight

import rego.v1

# Network Load Balancers verify client certificates on TLS listeners since
# 2026-11-19 (measured 2026-12-22: a TLS listener with Mode verify and a trust store
# deploys), so mutual TLS is refused only on the listeners that are not secure.
_pf_elblmh_fix := "Drop MutualAuthentication unless the listener protocol is HTTPS (Application Load Balancer) or TLS (Network Load Balancer)"

_pf_elblmh_url := "https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_MutualAuthenticationAttributes.html"

violation contains make_diag_full("pf-elbv2-listener-mtls-https-only", "ERROR", name,
	"Properties.MutualAuthentication",
	sprintf("MutualAuthentication is set on a %s; mutual TLS is only configured on an HTTPS listener (Application Load Balancer) or a TLS listener (Network Load Balancer)", [_pf_elb_listener_label(name)]),
	_pf_elblmh_fix, _pf_elblmh_url) if {	some name in _pf_elb_listeners
	ma := resolve(name, "Properties.MutualAuthentication")
	is_object(ma)
	# An empty block counts as absent (#573).
	ma != {}
	proto := object.get(_pf_elb_props(name), "Protocol", _pf_default("pf-elbv2-listener-mtls-https-only", "Protocol"))
	not proto in {"HTTPS", "TLS"}
}
