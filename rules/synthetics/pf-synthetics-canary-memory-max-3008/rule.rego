package cdk_preflight

import rego.v1

# CreateCanary takes any MemoryInMB from 960 up (the minimum is in the schema and the
# engine blocks it), then creates the canary's Lambda function, which refuses more
# than 3008 MB; the canary lands in ERROR and the stack rolls back.
violation contains make_diag_full("pf-synthetics-canary-memory-max-3008", "ERROR", name,
	"Properties.RunConfig.MemoryInMB",
	sprintf("RunConfig.MemoryInMB is %v; a canary's Lambda function takes at most 3008 MB, so the canary goes to ERROR with \"'MemorySize' value failed to satisfy constraint: Member must have value less than or equal to 3008\"", [m]),
	"Set RunConfig.MemoryInMB to 3008 or less (in CDK, the Canary's memory prop); CloudWatch Synthetics does not offer Lambda's 10,240 MB range",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-synthetics-canary-runconfig.html") if {
	some name in resources_of_type("AWS::Synthetics::Canary")
	m := _pf_lit(name, "Properties.RunConfig.MemoryInMB")
	n := _pf_tonum(m)
	n > 3008
}
