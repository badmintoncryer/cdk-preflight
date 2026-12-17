package cdk_preflight

import rego.v1

_pf_dbeunr_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-docdbelastic-cluster.html#cfn-docdbelastic-cluster-adminusername"

_pf_dbeunr_fix := "Pick another AdminUserName; admin, serviceadmin, rdsadmin and rdsrepladmin are reserved by the engine in any letter case"

# Measured reserved names only (root and mongo were accepted).
_pf_dbeunr_reserved := {"admin", "serviceadmin", "rdsadmin", "rdsrepladmin"}

violation contains make_diag_full("pf-docdbelastic-admin-username-reserved", "ERROR", name,
	"Properties.AdminUserName",
	sprintf("AdminUserName '%s' is reserved; CreateCluster fails with \"AdminUsername '%s' cannot be used as it is a reserved word used by the engine.\"", [u, u]),
	_pf_dbeunr_fix, _pf_dbeunr_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	u := _pf_lit(name, "Properties.AdminUserName")
	is_string(u)
	lower(u) in _pf_dbeunr_reserved
}
