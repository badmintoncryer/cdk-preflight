package cdk_preflight

import rego.v1

# CreateChannel: "The channel isn't valid. Every output must have exactly one of the DashPlaylistSettings
# attribute or the HlsPlaylistSettings attribute." (api-probe 2026-12-17: neither and both are rejected).
_pf_mtcop_has(o, k) if object.get(o, k, "__pf_absent") != "__pf_absent"

violation contains make_diag_full("pf-mediatailor-channel-output-playlist", "ERROR", name, o.path,
	sprintf("the channel output %s has %d of HlsPlaylistSettings / DashPlaylistSettings; MediaTailor needs exactly one per output", [o.path, n]),
	"Give each output exactly one of HlsPlaylistSettings or DashPlaylistSettings; use one output per format",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	some o in _pf_mediatailorlib_outputs(name)
	n := count([k | some k in ["HlsPlaylistSettings", "DashPlaylistSettings"]; _pf_mtcop_has(o.value, k)])
	n != 1
}
