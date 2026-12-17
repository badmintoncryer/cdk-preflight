package cdk_preflight

import rego.v1

# PlaybackMode and Tier are closed enums in the registry schema, and the bundled engine reports a value
# outside them only as a warning, which blocks nothing. The values are case-sensitive. CloudFormation's
# server-side schema validation refuses the stack before the handler runs ("Validation failed with 1 error(s)"),
# and CreateChannel itself answers "Value for PlaybackMode is not valid." / "Value for Tier is not valid." for
# loop / basic (bench and api-probe 2026-12-17). Found by the emulator sweep.
_pf_mtcev_allowed := {"PlaybackMode": {"LOOP", "LINEAR"}, "Tier": {"BASIC", "STANDARD"}}

violation contains make_diag_full("pf-mediatailor-channel-enum-values", "ERROR", name,
	"Properties.PlaybackMode",
	sprintf("PlaybackMode \"%v\" is not LOOP or LINEAR (the values are case-sensitive); CloudFormation refuses the deploy with \"Validation failed with 1 error(s)\"", [v]),
	"Write PlaybackMode as LOOP or LINEAR, in upper case",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	v := _pf_lit(name, "Properties.PlaybackMode")
	is_string(v)
	not v in _pf_mtcev_allowed.PlaybackMode
}

violation contains make_diag_full("pf-mediatailor-channel-enum-values", "ERROR", name,
	"Properties.Tier",
	sprintf("Tier \"%v\" is not BASIC or STANDARD (the values are case-sensitive); CloudFormation refuses the deploy with \"Validation failed with 1 error(s)\"", [v]),
	"Write Tier as BASIC or STANDARD, in upper case",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	v := _pf_lit(name, "Properties.Tier")
	is_string(v)
	not v in _pf_mtcev_allowed.Tier
}
