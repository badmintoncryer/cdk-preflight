package cdk_preflight

import rego.v1

# The engine knows the enum and reports it only as a warning (W3030), so nothing
# stops the deploy; stopgap until it is an error (upstream: pending-engine).
violation contains make_diag_full("pf-synthetics-canary-provisioned-cleanup-enum", "ERROR", name,
	"Properties.ProvisionedResourceCleanup",
	sprintf("ProvisionedResourceCleanup is '%s'; only AUTOMATIC or OFF (upper case) is allowed, and CloudFormation stops the create with \"failed validation constraint for keyword [enum]\"", [v]),
	"Write AUTOMATIC (delete the canary's Lambda function and layer with the canary) or OFF",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-synthetics-canary.html") if {
	some name in resources_of_type("AWS::Synthetics::Canary")
	v := _pf_synlib_str(name, ["ProvisionedResourceCleanup"])
	not v in {"AUTOMATIC", "OFF"}
}
