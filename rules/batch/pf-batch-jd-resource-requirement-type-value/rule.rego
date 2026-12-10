package cdk_preflight

import rego.v1

# The registry schema types Type as a free string. The service compares it
# case-sensitively ("vcpu" is refused), unlike the job definition's own Type.
violation contains make_diag_full("pf-batch-jd-resource-requirement-type-value", "ERROR", name,
	sprintf("%s.Type", [x.path]),
	sprintf("ResourceRequirements Type %v is not VCPU, MEMORY or GPU (\"%v is not a supported type for resourceRequirement.\")", [t, t]),
	"Use VCPU, MEMORY or GPU, in upper case",
	"https://docs.aws.amazon.com/batch/latest/APIReference/API_ResourceRequirement.html") if {
	some name in resources_of_type("AWS::Batch::JobDefinition")
	some x in _pf_batch_rr_entries(name)
	t := _pf_lit(name, sprintf("%s.Type", [x.path]))
	is_string(t)
	not t in {"VCPU", "MEMORY", "GPU"}
}
