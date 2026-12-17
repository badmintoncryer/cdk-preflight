package cdk_preflight

import rego.v1

_pf_dbeunf_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-docdbelastic-cluster.html#cfn-docdbelastic-cluster-adminusername"

_pf_dbeunf_fix := "Use 1-63 letters or numbers in AdminUserName (no hyphens, underscores or other characters), e.g. pfadmin1"

# A name that does not start with a letter is pf-docdbelastic-admin-username-first-char's.
violation contains make_diag_full("pf-docdbelastic-admin-username-format", "ERROR", name,
	"Properties.AdminUserName",
	sprintf("AdminUserName '%s' is not 1-63 letters or numbers; CreateCluster fails with \"Invalid admin user name - %s.\"", [u, u]),
	_pf_dbeunf_fix, _pf_dbeunf_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	u := _pf_lit(name, "Properties.AdminUserName")
	is_string(u)
	regex.match(`^[A-Za-z]`, u)
	not regex.match(`^[A-Za-z][A-Za-z0-9]{0,62}$`, u)
}
