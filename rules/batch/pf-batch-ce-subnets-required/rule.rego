package cdk_preflight

import rego.v1

# Measured for FARGATE and EC2 (absent and empty list alike). ECS managed
# instances and a launch template are left alone: neither was measured.
violation contains make_diag_full("pf-batch-ce-subnets-required", "ERROR", name,
	"Properties.ComputeResources.Subnets",
	sprintf("ComputeResources.Type %v lists no subnet (\"Resource subnets are required.\")", [t]),
	"List at least one subnet",
	"https://docs.aws.amazon.com/batch/latest/APIReference/API_ComputeResource.html") if {
	some name in resources_of_type("AWS::Batch::ComputeEnvironment")
	t := _pf_batch_crtype(name)
	t in {"FARGATE", "FARGATE_SPOT", "EC2", "SPOT"}
	not _pf_batch_lt(name)
	not _pf_unknown(name, "Properties.ComputeResources.Subnets")
	count(_pf_batch_ce_subnets(name)) == 0
}
