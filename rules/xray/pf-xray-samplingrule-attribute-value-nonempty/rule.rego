package cdk_preflight

import rego.v1

# The registry schema allows any string as an attribute value, but CreateSamplingRule requires every
# value to be 1-32 characters; the empty string is the case the 32-character rule does not cover.
violation contains make_diag_full("pf-xray-samplingrule-attribute-value-nonempty", "ERROR", name,
	p,
	msg,
	"Give the attribute a value of 1-32 characters, or use \"*\" to match any value; an empty value is refused",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-xray-samplingrule-samplingrule.html") if {
	some name in resources_of_type("AWS::XRay::SamplingRule")
	sr := _pf_xraylib_sr(name)
	attrs := object.get(sr, "Attributes", null)
	is_object(attrs)
	some k, v in attrs
	v == ""
	p := sprintf("Properties.SamplingRule.Attributes.%s", [k])
	msg := sprintf("SamplingRule.Attributes value for '%s' is empty; CreateSamplingRule fails with \"Map value must satisfy constraint: [Member must have length less than or equal to 32, Member must have length greater than or equal to 1]\"", [k])
}
