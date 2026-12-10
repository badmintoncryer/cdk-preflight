package cdk_preflight

import rego.v1

# A task definition with NetworkMode none has no network to map ports into, and
# RegisterTaskDefinition refuses any port mapping there. An empty PortMappings list
# registers (measured), so only a non-empty list is judged.
violation contains make_diag_full("pf-ecs-port-mappings-network-none", "ERROR", name,
	sprintf("Properties.ContainerDefinitions.%d.PortMappings", [c.index]),
	sprintf("Container '%s' has port mappings in a task definition with NetworkMode none; RegisterTaskDefinition fails with \"Port mappings are not supported when networkMode=none\"", [_pf_ecs_cname(c)]),
	"Remove the PortMappings, or use NetworkMode bridge, host or awsvpc if the container has to accept connections",
	"https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	_pf_lit(name, "Properties.NetworkMode") == "none"
	some c in _pf_ecs_containers(name)
	path := sprintf("Properties.ContainerDefinitions.%d.PortMappings", [c.index])
	_pf_unconditional_list(name, path)
	count(flatten_list(name, path)) > 0
}
