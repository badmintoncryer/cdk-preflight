package cdk_preflight

import rego.v1

# The registry schema leaves both keys optional; RegisterJobDefinition refuses
# an entry without either, and treats an empty Value as a missing one (measured
# for ContainerProperties, a node range's Container and ECS task containers).
violation contains make_diag_full("pf-batch-jd-resource-requirement-fields", "ERROR", name,
	x.path,
	"this ResourceRequirements entry has no Value (\"Value must be provided in resourceRequirement.\")",
	"Give the entry a Value, or remove it",
	"https://docs.aws.amazon.com/batch/latest/APIReference/API_ResourceRequirement.html") if {
	some name in resources_of_type("AWS::Batch::JobDefinition")
	some x in _pf_batch_rr_entries(name)
	_pf_batch_rrf_no_value(x.e)
}

violation contains make_diag_full("pf-batch-jd-resource-requirement-fields", "ERROR", name,
	x.path,
	"this ResourceRequirements entry has no Type (\"Type must be provided in resourceRequirement.\")",
	"Set Type to VCPU, MEMORY or GPU",
	"https://docs.aws.amazon.com/batch/latest/APIReference/API_ResourceRequirement.html") if {
	some name in resources_of_type("AWS::Batch::JobDefinition")
	some x in _pf_batch_rr_entries(name)
	not _pf_batch_ohas(x.e, "Type")
}

# An omitted Value and an empty one are both refused (measured; omission declared in meta.yaml).
_pf_batch_rrf_no_value(e) if not _pf_batch_ohas(e, "Value")

_pf_batch_rrf_no_value(e) if e.Value == ""
