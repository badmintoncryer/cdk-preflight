package cdk_preflight

import rego.v1

# The registry schema types ServiceEnvironmentType as a free string; the
# service accepts one value, compared case-sensitively.
violation contains make_diag_full("pf-batch-se-type-value", "ERROR", name,
	"Properties.ServiceEnvironmentType",
	sprintf("ServiceEnvironmentType is %v (\"Invalid service environment type %v. Valid service environment types are [SAGEMAKER_TRAINING].\")", [t, t]),
	"Set ServiceEnvironmentType: SAGEMAKER_TRAINING",
	"https://docs.aws.amazon.com/batch/latest/APIReference/API_CreateServiceEnvironment.html") if {
	some name in resources_of_type("AWS::Batch::ServiceEnvironment")
	t := _pf_lit(name, "Properties.ServiceEnvironmentType")
	is_string(t)
	t != "SAGEMAKER_TRAINING"
}
