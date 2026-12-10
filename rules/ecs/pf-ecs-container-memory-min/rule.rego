package cdk_preflight

import rego.v1

# Container-level sizes have floors the registry schema does not carry: Memory and
# MemoryReservation must be at least 1 MiB and Cpu must not be negative (measured:
# Memory 1, MemoryReservation 1 and Cpu 0 register; 0, 0 and -1 are refused). The
# task-level sizes are other rules.

_pf_ecs_cmin(name, c, k) := n if {
	n := _pf_tonum(_pf_lit(name, sprintf("Properties.ContainerDefinitions.%d.%s", [c.index, k])))
}

violation contains make_diag_full("pf-ecs-container-memory-min", "ERROR", name,
	sprintf("Properties.ContainerDefinitions.%d.Memory", [c.index]),
	sprintf("Container '%s' sets Memory to %v; RegisterTaskDefinition fails with \"Invalid 'memory' setting for container\"", [_pf_ecs_cname(c), n]),
	"Set Memory to the hard limit in MiB the container may use (at least 1; in practice the image needs far more, and Docker itself refuses less than 6 MiB at run time), or remove it and set MemoryReservation or task-level Memory instead",
	"https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	some c in _pf_ecs_containers(name)
	n := _pf_ecs_cmin(name, c, "Memory")
	n < 1
}

violation contains make_diag_full("pf-ecs-container-memory-min", "ERROR", name,
	sprintf("Properties.ContainerDefinitions.%d.MemoryReservation", [c.index]),
	sprintf("Container '%s' sets MemoryReservation to %v; RegisterTaskDefinition fails with \"Invalid 'memoryReservation' setting for container\"", [_pf_ecs_cname(c), n]),
	"Set MemoryReservation to the soft limit in MiB (at least 1), or remove it",
	"https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	some c in _pf_ecs_containers(name)
	n := _pf_ecs_cmin(name, c, "MemoryReservation")
	n < 1
}

violation contains make_diag_full("pf-ecs-container-memory-min", "ERROR", name,
	sprintf("Properties.ContainerDefinitions.%d.Cpu", [c.index]),
	sprintf("Container '%s' sets Cpu to %v; RegisterTaskDefinition fails with \"Invalid 'cpu' setting for container\"", [_pf_ecs_cname(c), n]),
	"Set Cpu to 0 or more CPU units (1024 = 1 vCPU), or remove it",
	"https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	some c in _pf_ecs_containers(name)
	n := _pf_ecs_cmin(name, c, "Cpu")
	n < 0
}
