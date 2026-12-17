package cdk_preflight

import rego.v1

# A resource can be associated with a Profile once. The CloudFormation handler
# identifies a ProfileResourceAssociation by "<ProfileId>-<ResourceArn>", so a
# second association of the same pair fails with "Resource of type
# 'AWS::Route53Profiles::ProfileResourceAssociation' with identifier ... already
# exists" whatever the resource type (the API alone answers RSLVR-05304 for a
# rule group). The same resource on another Profile is accepted (measured), so
# the key is the pair.
violation contains make_diag_full("pf-route53profiles-profileresourceassociation-duplicate-resource", "ERROR", name,
	"Properties.ResourceArn",
	"another ProfileResourceAssociation in this template associates the same resource with the same Profile; a resource is associated with a Profile once",
	"Remove the duplicate association, or point it at another resource or another Profile",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53profiles_AssociateResourceToProfile.html") if {
	some name in resources_of_type("AWS::Route53Profiles::ProfileResourceAssociation")
	p := _pf_r53r_props(name)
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
