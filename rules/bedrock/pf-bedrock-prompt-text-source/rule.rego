package cdk_preflight

import rego.v1

# The registry schema lets a Text template configuration carry Text,
# TextS3Location, both or neither; the CloudFormation handler accepts exactly
# one (measured 2026-12-14: neither and both roll back with "Only one of either
# TextS3Location or Text can be supplied"; found by the emulator sweep).
violation contains make_diag_full("pf-bedrock-prompt-text-source", "ERROR", name,
	sprintf("Properties.Variants[%d].TemplateConfiguration.Text", [i]),
	sprintf("Variant %d of the prompt gives its Text template configuration %s; the deploy fails with \"Only one of either TextS3Location or Text can be supplied\"", [i, _pf_pts_what(n)]),
	"Give the Text template configuration exactly one of Text (the inline template) or TextS3Location",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-bedrock-prompt-textprompttemplateconfiguration.html") if {
	some name in resources_of_type("AWS::Bedrock::Prompt")
	vs := object.get(_pf_bedrocklib_props(name), "Variants", [])
	is_array(vs)
	some i, v in vs
	is_object(v)
	tc := object.get(v, "TemplateConfiguration", null)
	is_object(tc)
	not _pf_marker(tc)
	t := object.get(tc, "Text", null)
	is_object(t)
	not _pf_marker(t)
	n := count([k | some k in ["Text", "TextS3Location"]; _pf_bedrocklib_has(t, k)])
	n != 1
}

_pf_pts_what(0) := "neither Text nor TextS3Location"

_pf_pts_what(2) := "both Text and TextS3Location"
