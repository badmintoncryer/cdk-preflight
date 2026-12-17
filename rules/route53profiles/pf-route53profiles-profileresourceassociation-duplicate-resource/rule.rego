package cdk_preflight

import rego.v1

# A DNS Firewall rule group can be associated with a Profile once: the second
# association is refused with "[RSLVR-05304] This DNS Firewall rule group can't
# be associated to a Profile ... It is already associated to Profile". The same
# rule group on another Profile is accepted (measured), so the key is the pair.
violation contains make_diag_full("pf-route53profiles-profileresourceassociation-duplicate-resource", "ERROR", name,
	"Properties.ResourceArn",
	"another ProfileResourceAssociation in this template associates the same DNS Firewall rule group with the same Profile; a rule group is associated with a Profile once",
	"Remove the duplicate association, or point it at another rule group or another Profile",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53profiles_AssociateResourceToProfile.html") if {
	some name in resources_of_type("AWS::Route53Profiles::ProfileResourceAssociation")
	p := _pf_r53r_props(name)
	_pf_r53r_pra_kind(p) == "firewall-rule-group"
	pk := _pf_r53r_key(p, "ProfileId")
	rk := _pf_r53r_key(p, "ResourceArn")
	n := count([1 |
		some o in resources_of_type("AWS::Route53Profiles::ProfileResourceAssociation")
		q := _pf_r53r_props(o)
		_pf_r53r_key(q, "ProfileId") == pk
		_pf_r53r_key(q, "ResourceArn") == rk
	])
	n > 1
}
