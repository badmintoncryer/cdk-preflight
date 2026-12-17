package cdk_preflight

import rego.v1

_pf_mdbadu_url := "https://docs.aws.amazon.com/memorydb/latest/devguide/clusters.acls.html"

_pf_mdbadu_fix := "Remove default from UserNames and list your own AWS::MemoryDB::User names; the default user belongs only to the open-access ACL"

violation contains make_diag_full("pf-memorydb-acl-default-user", "ERROR", name,
	"Properties.UserNames",
	"UserNames contains 'default'; CreateACL fails with \"default user can't be added to another ACL.\"",
	_pf_mdbadu_fix, _pf_mdbadu_url) if {
	some name in resources_of_type("AWS::MemoryDB::ACL")
	some it in flatten_list(name, "Properties.UserNames")
	_pf_is_lit(it.value)
	it.value == "default"
}
