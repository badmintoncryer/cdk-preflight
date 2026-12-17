package cdk_preflight

import rego.v1

# CreateSamplingRule accepts "*", an empty string or an ARN in ResourceARN; anything that does not
# start with "arn:" is refused ("Invalid resource ARN: ... Malformed ARN - doesn't start with 'arn:'").
# Only that prefix is judged: what the service checks after it was not measured for every shape.
violation contains make_diag_full("pf-xray-samplingrule-resource-arn-format", "ERROR", name,
	"Properties.SamplingRule.ResourceARN",
	msg,
	"Set ResourceARN to \"*\" to match every resource, or to the full ARN of the resource the service runs on (arn:aws:...); a name, an ID or a pattern without the arn: prefix is refused",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-xray-samplingrule-samplingrule.html") if {
	some name in resources_of_type("AWS::XRay::SamplingRule")
	v := _pf_lit(name, "Properties.SamplingRule.ResourceARN")
	is_string(v)
	v != "*"
	v != ""
	not startswith(v, "arn:")
	msg := sprintf("SamplingRule.ResourceARN is '%s'; CreateSamplingRule fails with \"Invalid resource ARN: %s. Malformed ARN - doesn't start with 'arn:'\"", [v, v])
}
