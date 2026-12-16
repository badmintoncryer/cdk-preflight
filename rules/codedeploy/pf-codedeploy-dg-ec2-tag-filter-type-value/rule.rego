package cdk_preflight

import rego.v1

# The registry schema leaves Type an open string; the service compares it
# case-sensitively, in the flat filter list and inside tag set groups alike.
_pf_cdtagtype_ok := {"KEY_ONLY", "VALUE_ONLY", "KEY_AND_VALUE"}

violation contains make_diag_full("pf-codedeploy-dg-ec2-tag-filter-type-value", "ERROR", name,
	path,
	sprintf("Ec2TagFilters Type is '%v'; the deployment group create fails with \"Unknown EC2 Tag Filter type provided:%v\"", [t, t]),
	"Write KEY_ONLY, VALUE_ONLY or KEY_AND_VALUE, in upper case",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_EC2TagFilter.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	fs := _pf_codedeploylib_props(name).Ec2TagFilters
	is_array(fs)
	some i, _ in fs
	path := sprintf("Properties.Ec2TagFilters.%d.Type", [i])
	t := _pf_lit(name, path)
	not t in _pf_cdtagtype_ok
}

violation contains make_diag_full("pf-codedeploy-dg-ec2-tag-filter-type-value", "ERROR", name,
	path,
	sprintf("Ec2TagSet filter Type is '%v'; the deployment group create fails with \"Unknown EC2 Tag Filter type provided:%v\"", [t, t]),
	"Write KEY_ONLY, VALUE_ONLY or KEY_AND_VALUE, in upper case",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_EC2TagFilter.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	ls := _pf_codedeploylib_obj(_pf_codedeploylib_props(name), "Ec2TagSet").Ec2TagSetList
	is_array(ls)
	some i, g in ls
	is_array(object.get(g, "Ec2TagGroup", null))
	some j, _ in g.Ec2TagGroup
	path := sprintf("Properties.Ec2TagSet.Ec2TagSetList.%d.Ec2TagGroup.%d.Type", [i, j])
	t := _pf_lit(name, path)
	not t in _pf_cdtagtype_ok
}
