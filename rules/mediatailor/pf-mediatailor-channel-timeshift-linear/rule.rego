package cdk_preflight

import rego.v1

# CreateChannel: "The channel isn't valid. A TimeShiftConfiguration can only be provided on LINEAR channels."
# and, on a LINEAR channel of Tier BASIC (or Tier omitted), "... can only be provided on STANDARD channels."
# (api-probe and bench 2026-12-17).
_pf_mtctl_has(name) if object.get(input.resources[name], ["properties", "TimeShiftConfiguration"], "__pf_absent") != "__pf_absent"

violation contains make_diag_full("pf-mediatailor-channel-timeshift-linear", "ERROR", name,
	"Properties.TimeShiftConfiguration",
	"the channel has PlaybackMode LOOP and a TimeShiftConfiguration; MediaTailor accepts time-shifted viewing only on LINEAR channels",
	"Remove TimeShiftConfiguration, or set PlaybackMode to LINEAR with a FillerSlate",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	_pf_lit(name, "Properties.PlaybackMode") == "LOOP"
	_pf_mtctl_has(name)
}

violation contains make_diag_full("pf-mediatailor-channel-timeshift-linear", "ERROR", name,
	"Properties.TimeShiftConfiguration",
	sprintf("the LINEAR channel has Tier %s and a TimeShiftConfiguration; MediaTailor accepts time-shifted viewing only on STANDARD channels", [t]),
	"Set Tier to STANDARD (Tier can only be set when the channel is created), or remove TimeShiftConfiguration",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	_pf_lit(name, "Properties.PlaybackMode") == "LINEAR"
	t := _pf_mediatailorlib_tier(name)
	t != "STANDARD"
	_pf_mtctl_has(name)
}
