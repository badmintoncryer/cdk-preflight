package cdk_preflight

import rego.v1

# CreateChannel: "The channel isn't valid. A channel must have an outputs attribute." for an empty Outputs
# list (api-probe 2026-12-17); the schema has no minItems.
violation contains make_diag_full("pf-mediatailor-channel-outputs-empty", "ERROR", name,
	"Properties.Outputs",
	"the channel's Outputs list is empty; MediaTailor needs at least one output",
	"Add an output with ManifestName, SourceGroup and one of HlsPlaylistSettings or DashPlaylistSettings",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	l := object.get(input.resources[name], ["properties", "Outputs"], null)
	is_array(l)
	count(l) == 0
}
