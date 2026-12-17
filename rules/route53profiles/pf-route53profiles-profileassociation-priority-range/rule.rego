package cdk_preflight

import rego.v1

# AssociateProfile takes a Priority between 100 and 9900 (the API model's
# Priority shape, enforced as "Member must have value greater than or equal to
# 100" / "less than or equal to 9900"). The CloudFormation schema has no bounds,
# so the engine accepts any integer. An association without Priority gets 100.
_pf_r53pa_prio_ok(v) if {
	v >= 100
	v <= 9900
}

violation contains make_diag_full("pf-route53profiles-profileassociation-priority-range", "ERROR", name,
	"Properties.Priority",
	sprintf("Priority is %v; a Route 53 Profile association takes a priority between 100 and 9900", [v]),
	"Set Priority between 100 and 9900 (lower values take precedence; the first association of a VPC gets 100 when Priority is omitted, so give the others 101 and up)",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53profiles_AssociateProfile.html") if {
	some name in resources_of_type("AWS::Route53Profiles::ProfileAssociation")
	v := _pf_onum(_pf_r53r_props(name), "Priority")
	not _pf_r53pa_prio_ok(v)
}
