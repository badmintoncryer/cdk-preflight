package cdk_preflight

import rego.v1

# Two Profile associations of one VPC cannot share a Priority: the second is
# refused with "[RSLVR-05305] This priority is the same with another
# association". Only literal priorities are compared; two associations without
# Priority are pf-route53profiles-profileassociation-one-per-vpc.
_pf_r53pu_prio(name) := v if {
	v := _pf_onum(_pf_r53r_props(name), "Priority")
}

violation contains make_diag_full("pf-route53profiles-profileassociation-priority-unique", "ERROR", name,
	"Properties.Priority",
	sprintf("another ProfileAssociation in this template attaches a Profile to the same VPC with Priority %v; each association of a VPC needs its own priority", [v]),
	"Give every ProfileAssociation of the VPC a different Priority between 100 and 9900 (lower values take precedence)",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53profiles_AssociateProfile.html") if {
	some name in resources_of_type("AWS::Route53Profiles::ProfileAssociation")
	v := _pf_r53pu_prio(name)
	k := _pf_r53r_key(_pf_r53r_props(name), "ResourceId")
	n := count([1 |
		some o in resources_of_type("AWS::Route53Profiles::ProfileAssociation")
		_pf_r53r_key(_pf_r53r_props(o), "ResourceId") == k
		_pf_r53pu_prio(o) == v
	])
	n > 1
}
