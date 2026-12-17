package cdk_preflight

import rego.v1

_pf_mdbas_url := "https://docs.aws.amazon.com/memorydb/latest/devguide/clusters.acls.html"

_pf_mdbas_fix := "Drop the password and reset rules from AccessString: set passwords in AuthenticationMode.Passwords (Type password) or use Type iam, and build the string from on/off, ~key and &channel patterns and +/- commands or @categories"

_pf_mdbas_tokens(name) := ts if {
	s := _pf_lit(name, "Properties.AccessString")
	is_string(s)
	ts := [t | some t in split(lower(s), " "); t != ""]
}

# Redis password rules: >pw / <pw add or remove a password, #hash / !hash the same by hash,
# nopass / resetpass. MemoryDB refuses every one of them (api 2026-12-17); a bare ">" is
# refused as "The access-string is invalid." instead, so a prefix needs something after it.
_pf_mdbas_password_rule(t) if t in {"nopass", "resetpass"}

_pf_mdbas_password_rule(t) if {
	count(t) > 1
	substring(t, 0, 1) in {">", "<", "#", "!"}
}

violation contains make_diag_full("pf-memorydb-user-access-string", "ERROR", name,
	"Properties.AccessString",
	sprintf("the access string contains the password rule '%s'; CreateUser fails with \"Password rules are not supported in access string. Please use Passwords parameter to set/update user password.\"", [tok]),
	_pf_mdbas_fix, _pf_mdbas_url) if {
	some name in resources_of_type("AWS::MemoryDB::User")
	some tok in _pf_mdbas_tokens(name)
	_pf_mdbas_password_rule(tok)
}

violation contains make_diag_full("pf-memorydb-user-access-string", "ERROR", name,
	"Properties.AccessString",
	"the access string contains the rule 'reset'; CreateUser fails with \"reset rule is not supported in user api.\"",
	_pf_mdbas_fix, _pf_mdbas_url) if {
	some name in resources_of_type("AWS::MemoryDB::User")
	some tok in _pf_mdbas_tokens(name)
	tok == "reset"
}
