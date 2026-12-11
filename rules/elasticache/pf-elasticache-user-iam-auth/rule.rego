package cdk_preflight

import rego.v1

# AuthenticationMode Type iam is its own authentication type: the service
# refuses the top-level NoPasswordRequired flag and Passwords next to it,
# which pf-elasticache-user-authentication only checks against each other.

_pf_ecuia_url := "https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/auth-iam.html"

_pf_ecuia_fix := "With AuthenticationMode Type iam, drop NoPasswordRequired and Passwords (and keep UserName equal to UserId); use Type password or no-password-required for the other kinds of user"

_pf_ecuia_iam(name) if {
	m := input.resources[name].properties.AuthenticationMode
	is_object(m)
	t := m.Type
	is_string(t)
	not input.resources[t]
	lower(t) == "iam"
}

violation contains make_diag_full("pf-elasticache-user-iam-auth", "ERROR", name,
	"Properties.NoPasswordRequired",
	"NoPasswordRequired is true on a user whose AuthenticationMode is iam; the create call fails with \"No password required flag is true but provided authentication type is iam\"",
	_pf_ecuia_fix, _pf_ecuia_url) if {
	some name in resources_of_type("AWS::ElastiCache::User")
	_pf_ecuia_iam(name)
	_pf_lit(name, "Properties.NoPasswordRequired") == true
}

violation contains make_diag_full("pf-elasticache-user-iam-auth", "ERROR", name,
	"Properties.Passwords",
	"Passwords are set on a user whose AuthenticationMode is iam; the create call fails with \"Password field is not allowed with authentication type: iam\"",
	_pf_ecuia_fix, _pf_ecuia_url) if {
	some name in resources_of_type("AWS::ElastiCache::User")
	_pf_ecuia_iam(name)
	ps := resolve(name, "Properties.Passwords")
	is_array(ps)
	count(ps) > 0
}
