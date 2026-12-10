package cdk_preflight

import rego.v1

# WARN since 2026-12-10: RegisterTaskDefinition and CloudFormation accept a FARGATE Windows task
# definition on ARM64 once Cpu is 1 vCPU or more. The original fail template (256 CPU) failed only on
# the Windows 1-vCPU floor that pf-ecs-fargate-windows-cpu-under-1vcpu judges, so no deploy has
# shown the ARM64 pairing itself failing (see meta.yaml#repro.evidence).
violation contains make_diag_full("pf-ecs-windows-arm64", "WARN", name,
	"Properties.RuntimePlatform.CpuArchitecture",
	sprintf("RuntimePlatform pairs the Windows family '%s' with CpuArchitecture ARM64; Windows containers are documented for X86_64 only (the task definition itself registers)", [os]),
	"Use X86_64 with a Windows operating system family",
	"https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	os := resolve(name, "Properties.RuntimePlatform.OperatingSystemFamily")
	startswith(os, "WINDOWS")
	resolve(name, "Properties.RuntimePlatform.CpuArchitecture") == "ARM64"
}
