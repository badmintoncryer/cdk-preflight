package cdk_preflight

import rego.v1

# A Valkey user must authenticate with a password or IAM: CreateUser refuses
# the no-password-required type for engine valkey, whether it is asked for
# with the NoPasswordRequired flag or with AuthenticationMode.

_pf_ecvup_url := "https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Clusters.RBAC.html"

_pf_ecvup_fix := "Give the Valkey user one or two Passwords (16-128 characters) or AuthenticationMode Type iam; only Redis OSS users can be password-less"

_pf_ecvup_valkey(name) if lower(_pf_lit(name, "Properties.Engine")) == "valkey"

violation contains make_diag_full("pf-elasticache-valkey-user-password", "ERROR", name,
	"Properties.NoPasswordRequired",
	"NoPasswordRequired is true on a Valkey user; the deployment fails with \"No-password-required is not allowed for a user with engine Valkey\"",
	_pf_ecvup_fix, _pf_ecvup_url) if {
	some name in resources_of_type("AWS::ElastiCache::User")
	_pf_ecvup_valkey(name)
	_pf_lit(name, "Properties.NoPasswordRequired") == true
}

violation contains make_diag_full("pf-elasticache-valkey-user-password", "ERROR", name,
	"Properties.AuthenticationMode.Type",
	"AuthenticationMode Type is no-password-required on a Valkey user; the deployment fails with \"No-password-required is not allowed for a user with engine Valkey\"",
	_pf_ecvup_fix, _pf_ecvup_url) if {
	some name in resources_of_type("AWS::ElastiCache::User")
	_pf_ecvup_valkey(name)
	lower(_pf_lit(name, "Properties.AuthenticationMode.Type")) == "no-password-required"
}
