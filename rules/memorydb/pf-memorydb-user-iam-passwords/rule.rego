package cdk_preflight

import rego.v1

_pf_mdbip_url := "https://docs.aws.amazon.com/memorydb/latest/APIReference/API_AuthenticationMode.html"

_pf_mdbip_fix := "Remove AuthenticationMode.Passwords from an iam user (IAM authentication uses no password), or set Type to password to keep them"

violation contains make_diag_full("pf-memorydb-user-iam-passwords", "ERROR", name,
	"Properties.AuthenticationMode.Passwords",
	"AuthenticationMode Type is iam and Passwords are given; CreateUser fails with \"Password field is not allowed with authentication type: iam\"",
	_pf_mdbip_fix, _pf_mdbip_url) if {
	some name in resources_of_type("AWS::MemoryDB::User")
	mode := object.get(input.resources[name].properties, "AuthenticationMode", null)
	is_object(mode)
	t := _pf_oval(mode, "Type")
	_pf_is_lit(t)
	is_string(t)
	lower(t) == "iam"
	ps := _pf_oval(mode, "Passwords")
	is_array(ps)
	count(ps) > 0
}
