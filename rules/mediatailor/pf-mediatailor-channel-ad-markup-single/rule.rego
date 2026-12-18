package cdk_preflight

import rego.v1

# CreateChannel: "AdMarkupType list must contain only one of DATERANGE | SCTE35_ENHANCED." (api-probe
# 2026-12-17: [DATERANGE, DATERANGE] is rejected too).
violation contains make_diag_full("pf-mediatailor-channel-ad-markup-single", "ERROR", name,
	concat(".", [o.path, "HlsPlaylistSettings.AdMarkupType"]),
	sprintf("HlsPlaylistSettings.AdMarkupType has %d entries; MediaTailor accepts only one of DATERANGE or SCTE35_ENHANCED", [count(l)]),
	"Keep one AdMarkupType: DATERANGE (live or VOD) or SCTE35_ENHANCED (VOD only)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	some o in _pf_mediatailorlib_outputs(name)
	h := object.get(o.value, "HlsPlaylistSettings", null)
	is_object(h)
	l := object.get(h, "AdMarkupType", null)
	_pf_countable_items(l)
	count(l) > 1
}
