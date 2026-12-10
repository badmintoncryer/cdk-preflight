package cdk_preflight

import rego.v1

# Fargate refuses LinuxParameters.Swappiness on its own, not only next to MaxSwap
# (pf-ecs-fargate-max-swap judges MaxSwap). Any value is refused, 0 included.
violation contains make_diag_full("pf-ecs-fargate-swappiness", "ERROR", name,
	sprintf("Properties.ContainerDefinitions.%d.LinuxParameters.Swappiness", [c.index]),
	sprintf("Container '%s' sets LinuxParameters.Swappiness on a FARGATE task definition; RegisterTaskDefinition fails with \"Fargate compatible task definitions do not support swappiness\"", [_pf_ecs_cname(c)]),
	"Remove LinuxParameters.Swappiness (and MaxSwap): Fargate tasks have no swap. Keep them only for a task definition that runs on EC2",
	"https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	_pf_ecs_fargate(name)
	some c in _pf_ecs_containers(name)
	lp := _pf_ecs_cget(c, "LinuxParameters")
	_pf_ecs_ohas(lp, "Swappiness")
	_pf_ecs_oget(lp, "Swappiness") != null
}
