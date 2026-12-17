package cdk_preflight

import rego.v1

_pf_mdbur_url := "https://docs.aws.amazon.com/memorydb/latest/APIReference/API_CreateUser.html"

_pf_mdbur_fix := "Give the user an AccessString (for example 'on ~* &* +@all') and an AuthenticationMode (Type password with Passwords, or Type iam); the CloudFormation schema leaves both optional, CreateUser does not"

violation contains make_diag_full("pf-memorydb-user-required", "ERROR", name,
	"Properties.AccessString",
	"AccessString is not set; CreateUser fails with \"The access-string cannot be null.\"",
	_pf_mdbur_fix, _pf_mdbur_url) if {
	some name in resources_of_type("AWS::MemoryDB::User")
	_pf_cachelib_absent(name, "AccessString")
}

violation contains make_diag_full("pf-memorydb-user-required", "ERROR", name,
	"Properties.AuthenticationMode",
	"AuthenticationMode is not set; CreateUser needs it and the CloudFormation handler fails with an InternalFailure whose message is \"null\"",
	_pf_mdbur_fix, _pf_mdbur_url) if {
	some name in resources_of_type("AWS::MemoryDB::User")
	_pf_cachelib_absent(name, "AuthenticationMode")
}
