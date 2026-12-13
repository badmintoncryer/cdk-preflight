package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-route53resolver-rule-targetip-address-required", "ERROR", name,
	sprintf("Properties.TargetIps[%d]", [i]),
	"a TargetIps entry has neither Ip nor Ipv6",
	"Give every TargetIps entry the address of a target name server in Ip (IPv4) or Ipv6; Port and Protocol alone do not name a target",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_TargetAddress.html") if {
	some name in resources_of_type("AWS::Route53Resolver::ResolverRule")
	p := _pf_r53r_props(name)
	_pf_r53r_str(p, "RuleType") == "FORWARD"
	some i, t in _pf_r53r_arr(p, "TargetIps")
	is_object(t)
	not _pf_r53r_has(t, "Ip")
	not _pf_r53r_has(t, "Ipv6")
}
