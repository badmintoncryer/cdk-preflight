package cdk_preflight

import rego.v1

# RegisterTaskDefinition checks every container name: letters, numbers, hyphens and
# underscores, 1 to 255 characters. The registry schema leaves Name an open string, so
# the bundled engine does not see it. Three blocks, one per service message, each with
# its own fail template. Only literal names are judged (a Ref resolves to a logical id).

_pf_ecs_name_fmt(name) := [[c, v] |
	some c in _pf_ecs_containers(name)
	v := _pf_lit(name, sprintf("Properties.ContainerDefinitions.%d.Name", [c.index]))
	is_string(v)
]

violation contains make_diag_full("pf-ecs-container-name-format", "ERROR", name,
	sprintf("Properties.ContainerDefinitions.%d.Name", [c.index]),
	sprintf("Container name '%s' has a character other than letters, numbers, hyphens and underscores; RegisterTaskDefinition fails with \"Container.name contains invalid characters\"", [v]),
	"Rename the container with letters, numbers, hyphens and underscores only (a period, space or slash is not allowed). Links and DependsOn that name it must change with it",
	"https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	some [c, v] in _pf_ecs_name_fmt(name)
	not regex.match(`^[a-zA-Z0-9_-]*$`, v)
}

violation contains make_diag_full("pf-ecs-container-name-format", "ERROR", name,
	sprintf("Properties.ContainerDefinitions.%d.Name", [c.index]),
	sprintf("Container name is %d characters long; RegisterTaskDefinition fails with \"Container.name should be 255 characters or less\"", [count(v)]),
	"Shorten the container name to 255 characters or fewer",
	"https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	some [c, v] in _pf_ecs_name_fmt(name)
	count(v) > 255
}

violation contains make_diag_full("pf-ecs-container-name-format", "ERROR", name,
	sprintf("Properties.ContainerDefinitions.%d.Name", [c.index]),
	"Container name is empty; RegisterTaskDefinition fails with \"Container.name should not be null or empty\"",
	"Give the container a name of 1 to 255 letters, numbers, hyphens and underscores",
	"https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	some [c, v] in _pf_ecs_name_fmt(name)
	v == ""
}
