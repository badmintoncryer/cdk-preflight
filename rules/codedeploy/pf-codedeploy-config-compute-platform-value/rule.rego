package cdk_preflight

import rego.v1

# The registry schema leaves ComputePlatform an open string, and the value is
# case-sensitive: "server" is refused where "Server" is the default.
violation contains make_diag_full("pf-codedeploy-config-compute-platform-value", "ERROR", name,
	"Properties.ComputePlatform",
	sprintf("ComputePlatform '%v' is not a CodeDeploy compute platform; the deployment configuration create fails with \"ComputePlatform '%v' is not valid. Valid values are [Server, Lambda, ECS, Kubernetes]\"", [cp, cp]),
	"Write Server, Lambda or ECS with that exact capitalisation (EC2 and on-premises deployments are Server), or leave ComputePlatform out for Server",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_CreateDeploymentConfig.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentConfig")
	cp := _pf_lit(name, "Properties.ComputePlatform")
	not cp in {"Server", "Lambda", "ECS", "Kubernetes"}
}
