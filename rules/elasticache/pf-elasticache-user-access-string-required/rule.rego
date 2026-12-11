package cdk_preflight

import rego.v1

# AccessString is optional in the registry schema but required by CreateUser,
# so a user without one fails at deploy time.

_pf_ecuasr_url := "https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_CreateUser.html"

_pf_ecuasr_fix := "Give the user an AccessString, for example \"on ~* +@all\" for full access or \"off -@all\" for a disabled placeholder user"

violation contains make_diag_full("pf-elasticache-user-access-string-required", "ERROR", name,
	"Properties.AccessString",
	"the user has no AccessString; the deployment fails with \"The access-string cannot be null.\"",
	_pf_ecuasr_fix, _pf_ecuasr_url) if {
	some name in resources_of_type("AWS::ElastiCache::User")
	_pf_cachelib_absent(name, "AccessString")
}
