package cdk_preflight

import rego.v1

# Until 2026-12 a VPC took one Profile ("exceeded its maximum profile association
# limit", 2026-09-10). AWS then allowed several, ordered by the association's
# Priority, which may be omitted only on the first: the same two associations
# without Priority now fail with "Priority is required when associating
# additional profiles to a VPC" (monthly run 2026-12-04, #463). The rule fires
# only when two or more associations of one VPC lack Priority, because then at
# least one of them is an additional association without it, whichever is
# created first.
_pf_r53pa_no_priority(o) if object.get(_pf_r53r_props(o), "Priority", "__pf_absent") == "__pf_absent"

violation contains make_diag_full("pf-route53profiles-profileassociation-one-per-vpc", "ERROR", name,
	"Properties.Priority",
	"another ProfileAssociation in this template attaches a Profile to the same VPC and neither sets Priority; every association after the first needs one",
	"Set Priority on every ProfileAssociation of the VPC except the first (lower values take precedence)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53profiles-profileassociation.html") if {
	some name in resources_of_type("AWS::Route53Profiles::ProfileAssociation")
	_pf_r53pa_no_priority(name)
	k := _pf_r53r_key(_pf_r53r_props(name), "ResourceId")
	dup := [1 |
		some o in resources_of_type("AWS::Route53Profiles::ProfileAssociation")
		_pf_r53r_key(_pf_r53r_props(o), "ResourceId") == k
		_pf_r53pa_no_priority(o)
	]
	count(dup) > 1
}
