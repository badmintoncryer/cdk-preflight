package cdk_preflight

import rego.v1

# The registry schema does not require SamplingRule.Version, but the handler then sends 0 and
# CreateSamplingRule refuses it ("Value '0' at 'samplingRule.version' ... greater than or equal to 1").
violation contains make_diag_full("pf-xray-samplingrule-version-required", "ERROR", name,
	"Properties.SamplingRule.Version",
	"SamplingRule.Version is not set; CloudFormation sends 0 and CreateSamplingRule fails with \"Value '0' at 'samplingRule.version' failed to satisfy constraint: Member must have value greater than or equal to 1\"",
	"Set SamplingRule.Version to 1, the only version of the sampling rule format",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-xray-samplingrule-samplingrule.html") if {
	some name in resources_of_type("AWS::XRay::SamplingRule")
	sr := _pf_xraylib_sr(name)
	not _pf_marker(sr)
	not _pf_xraylib_has(sr, "__conditional")
	not _pf_xraylib_has(sr, "Version")
}
