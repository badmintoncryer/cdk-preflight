package cdk_preflight

import rego.v1

# UserId / UserGroupId: the registry schema's pattern is not anchored and has
# no maxLength, so only the service catches these. A trailing hyphen is
# accepted although the error text forbids it, and 40 characters are accepted
# although the text says "less than 40" (CreateUser / CreateUserGroup on
# 2026-12-11), so neither is judged here.

_pf_ecuid_url := "https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_CreateUser.html"

_pf_ecuid_fix := "Use at most 40 characters: start with a letter, then letters, digits and single hyphens (no '--', no underscores or dots)"

_pf_ecuid_table := [
	["AWS::ElastiCache::User", "UserId", "User id"],
	["AWS::ElastiCache::UserGroup", "UserGroupId", "User group id"],
]

_pf_ecuid_ok(s) if regex.match(`^[A-Za-z][A-Za-z0-9]*(-[A-Za-z0-9]+)*-?$`, s)

_pf_ecuid_ok(s) if s == ""

violation contains make_diag_full("pf-elasticache-user-id", "ERROR", name,
	sprintf("Properties.%s", [key]),
	sprintf("%s '%s' is not valid; the create call fails with \"%s must begin with a letter; must contain only ASCII letters, digits, and hyphens; and must not end with a hyphen or contain two consecutive hyphens.\"", [key, v, label]),
	_pf_ecuid_fix, _pf_ecuid_url) if {
	some [t, key, label] in _pf_ecuid_table
	some name in resources_of_type(t)
	v := _pf_lit(name, sprintf("Properties.%s", [key]))
	is_string(v)
	v != ""
	not _pf_ecuid_ok(v)
}

violation contains make_diag_full("pf-elasticache-user-id", "ERROR", name,
	sprintf("Properties.%s", [key]),
	sprintf("%s '%s' is %d characters; the create call fails with \"%s length must be less than 40.\" (40 itself is accepted)", [key, v, count(v), label]),
	_pf_ecuid_fix, _pf_ecuid_url) if {
	some [t, key, label] in _pf_ecuid_table
	some name in resources_of_type(t)
	v := _pf_lit(name, sprintf("Properties.%s", [key]))
	is_string(v)
	count(v) > 40
}
