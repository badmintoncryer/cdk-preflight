package cdk_preflight

import rego.v1

# CreateChannel: "Channels with Tier STANDARD cannot have PlaybackMode LOOP." (api-probe 2026-12-17).
violation contains make_diag_full("pf-mediatailor-channel-standard-loop", "ERROR", name,
	"Properties.Tier",
	"the channel has Tier STANDARD and PlaybackMode LOOP; MediaTailor rejects a STANDARD channel in LOOP mode",
	"Use Tier BASIC for a LOOP channel, or set PlaybackMode to LINEAR (with a FillerSlate) for a STANDARD channel",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	_pf_lit(name, "Properties.Tier") == "STANDARD"
	_pf_lit(name, "Properties.PlaybackMode") == "LOOP"
}
