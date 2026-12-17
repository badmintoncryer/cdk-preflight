package cdk_preflight

import rego.v1

# AssociateProfile and AssociateResourceToProfile take a Name of at most 64
# characters matching (?!^[0-9]+$)([a-zA-Z0-9\-_' ']+): letters, digits,
# hyphens, underscores, apostrophes and spaces, and not digits only. The
# CloudFormation schemas of both association types leave Name open (the
# Profile's own Name is checked by the engine).
_pf_r53an_types := {"AWS::Route53Profiles::ProfileAssociation", "AWS::Route53Profiles::ProfileResourceAssociation"}

_pf_r53an_bad(s) if not regex.match(`^[a-zA-Z0-9_' -]+$`, s)

_pf_r53an_bad(s) if regex.match(`^[0-9]+$`, s)

violation contains make_diag_full("pf-route53profiles-association-name-format", "ERROR", name,
	"Properties.Name",
	sprintf("Name '%s' is not valid for a Route 53 Profile association: use letters, digits, hyphens, underscores, apostrophes and spaces, and not digits only", [s]),
	"Replace the other characters (dots, slashes, colons, non-ASCII letters) with hyphens, or add a letter to an all-digit name",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53profiles_AssociateResourceToProfile.html") if {
	some t in _pf_r53an_types
	some name in resources_of_type(t)
	s := _pf_r53r_str(_pf_r53r_props(name), "Name")
	_pf_r53an_bad(s)
}

violation contains make_diag_full("pf-route53profiles-association-name-format", "ERROR", name,
	"Properties.Name",
	sprintf("Name is %d characters; a Route 53 Profile association name is at most 64", [count(s)]),
	"Shorten Name to 64 characters or fewer",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53profiles_AssociateResourceToProfile.html") if {
	some t in _pf_r53an_types
	some name in resources_of_type(t)
	s := _pf_r53r_str(_pf_r53r_props(name), "Name")
	count(s) > 64
}
