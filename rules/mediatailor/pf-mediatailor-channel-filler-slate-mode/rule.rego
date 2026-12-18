package cdk_preflight

import rego.v1

# CreateChannel (api-probe 2026-12-17): a LOOP channel with FillerSlate -> "You can't use filler slate with
# channels that have LOOP playback mode."; a LINEAR channel without it -> "The channel isn't valid. Linear
# channels must have a FillerSlate attribute.".
_pf_mtcfs_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html"

_pf_mtcfs_has(name) if object.get(input.resources[name], ["properties", "FillerSlate"], "__pf_absent") != "__pf_absent"

_pf_mtcfs_absent(name) if {
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "FillerSlate", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-mediatailor-channel-filler-slate-mode", "ERROR", name,
	"Properties.FillerSlate",
	"the channel has PlaybackMode LOOP and a FillerSlate; MediaTailor uses filler slate only on LINEAR channels and rejects the channel",
	"Remove FillerSlate, or set PlaybackMode to LINEAR (which changes how the channel plays its schedule)",
	_pf_mtcfs_url) if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	_pf_lit(name, "Properties.PlaybackMode") == "LOOP"
	_pf_mtcfs_has(name)
}

violation contains make_diag_full("pf-mediatailor-channel-filler-slate-mode", "ERROR", name,
	"Properties.FillerSlate",
	"the channel has PlaybackMode LINEAR and no FillerSlate; MediaTailor rejects a linear channel without filler slate",
	"Add FillerSlate with the SourceLocationName and VodSourceName of a VOD source (AWS::MediaTailor::VodSource) to play in the gaps",
	_pf_mtcfs_url) if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	_pf_lit(name, "Properties.PlaybackMode") == "LINEAR"
	_pf_mtcfs_absent(name)
}
