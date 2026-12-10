package cdk_preflight

import rego.v1

# RegisterTaskDefinition refuses an empty image reference. The registry schema only
# requires Image to be a string, so the bundled engine accepts "".
violation contains make_diag_full("pf-ecs-container-image-empty", "ERROR", name,
	sprintf("Properties.ContainerDefinitions.%d.Image", [c.index]),
	sprintf("Container '%s' has an empty Image; RegisterTaskDefinition fails with \"Container.image should not be null or empty\"", [_pf_ecs_cname(c)]),
	"Set Image to a repository reference such as public.ecr.aws/nginx/nginx:latest or <account>.dkr.ecr.<region>.amazonaws.com/<repo>:<tag>. With CDK, ContainerImage.fromRegistry / fromEcrRepository / fromAsset fill it in; an empty string usually comes from an unset environment variable or parameter",
	"https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	some c in _pf_ecs_containers(name)
	_pf_lit(name, sprintf("Properties.ContainerDefinitions.%d.Image", [c.index])) == ""
}
