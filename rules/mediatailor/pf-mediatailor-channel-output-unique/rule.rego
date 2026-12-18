package cdk_preflight

import rego.v1

# CreateChannel: "The channel has outputs with duplicate manifest names." and "The channel has outputs with
# duplicate source groups." (api-probe 2026-12-17).
_pf_mtcou_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html"

_pf_mtcou_vals(name, k) := [v |
	some o in _pf_mediatailorlib_outputs(name)
	v := _pf_lit(name, concat(".", [o.path, k]))
	is_string(v)
]

violation contains make_diag_full("pf-mediatailor-channel-output-unique", "ERROR", name, "Properties.Outputs",
	sprintf("two channel outputs have ManifestName '%s'; MediaTailor rejects the channel", [v]),
	"Give every output its own ManifestName (it becomes part of the playback URL), e.g. index-hls and index-dash",
	_pf_mtcou_url) if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	vs := _pf_mtcou_vals(name, "ManifestName")
	some v in vs
	count([x | some x in vs; x == v]) > 1
}

violation contains make_diag_full("pf-mediatailor-channel-output-unique", "ERROR", name, "Properties.Outputs",
	sprintf("two channel outputs have SourceGroup '%s'; MediaTailor rejects the channel", [v]),
	"Give every output its own SourceGroup, matching a different HttpPackageConfigurations entry of the VOD sources",
	_pf_mtcou_url) if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	vs := _pf_mtcou_vals(name, "SourceGroup")
	some v in vs
	count([x | some x in vs; x == v]) > 1
}
