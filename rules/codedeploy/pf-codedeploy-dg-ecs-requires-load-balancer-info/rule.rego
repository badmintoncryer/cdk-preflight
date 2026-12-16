package cdk_preflight

import rego.v1

# An ECS deployment group shifts traffic between two target groups, so it
# cannot exist without them. The check comes before the ECS service is looked
# up (measured 2026-12-16 us-east-1 with a service that does not exist).
violation contains make_diag_full("pf-codedeploy-dg-ecs-requires-load-balancer-info", "ERROR", name,
	"Properties.LoadBalancerInfo",
	"The application is the ECS compute platform and the deployment group has no LoadBalancerInfo; the deployment group create fails with \"For ECS deployment group, loadBalancerInfo must be specified\"",
	"Add LoadBalancerInfo.TargetGroupPairInfoList with the blue and green target groups and the production listener of the service's load balancer",
	"https://docs.aws.amazon.com/codedeploy/latest/userguide/deployment-groups-create-ecs.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	_pf_codedeploylib_dg_platform(name) == "ECS"
	not _pf_codedeploylib_has(_pf_codedeploylib_props(name), "LoadBalancerInfo")
}
