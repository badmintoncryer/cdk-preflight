package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-codedeploy-dg-target-group-name-not-empty", "ERROR", name,
	path,
	"A target group in LoadBalancerInfo.TargetGroupInfoList has an empty Name; the deployment group create fails with \"no target group name has been specified in targetGroupInfoList\"",
	"Write the name of the target group (not its ARN), or remove the entry",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_TargetGroupInfo.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	l := _pf_codedeploylib_obj(_pf_codedeploylib_props(name), "LoadBalancerInfo").TargetGroupInfoList
	is_array(l)
	some i, _ in l
	path := sprintf("Properties.LoadBalancerInfo.TargetGroupInfoList.%d.Name", [i])
	_pf_lit(name, path) == ""
}
