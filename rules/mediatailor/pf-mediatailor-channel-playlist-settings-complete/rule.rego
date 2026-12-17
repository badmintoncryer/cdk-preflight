package cdk_preflight

import rego.v1

# The CloudFormation handler of AWS::MediaTailor::Channel reads the playlist settings' numbers unboxed and
# fails with InternalFailure "Cannot invoke \"java.lang.Double.intValue()\" because the return value of
# \"software.amazon.mediatailor.channel.<Dash|Hls>PlaylistSettings.get<Field>()\" is null" when one is omitted
# (bench 2026-12-17: DASH without ManifestWindowSeconds, MinBufferTimeSeconds, MinUpdatePeriodSeconds or
# SuggestedPresentationDelaySeconds, HLS without ManifestWindowSeconds). CreateChannel itself accepts these
# omissions (api-probe the same day), so only a template sees this; AdMarkupType may be omitted.
_pf_mtcpsc_keys := {
	"DashPlaylistSettings": ["ManifestWindowSeconds", "MinBufferTimeSeconds", "MinUpdatePeriodSeconds", "SuggestedPresentationDelaySeconds"],
	"HlsPlaylistSettings": ["ManifestWindowSeconds"],
}

violation contains make_diag_full("pf-mediatailor-channel-playlist-settings-complete", "ERROR", name,
	concat(".", [o.path, s, k]),
	sprintf("%s has no %s; the CloudFormation handler of AWS::MediaTailor::Channel fails with InternalFailure (a null %s)", [s, k, k]),
	"Set every number: HlsPlaylistSettings.ManifestWindowSeconds (30-3600), and for DASH ManifestWindowSeconds (30-3600), MinBufferTimeSeconds, MinUpdatePeriodSeconds and SuggestedPresentationDelaySeconds (2-60 each), e.g. 30 / 30 / 2 / 25",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	some o in _pf_mediatailorlib_outputs(name)
	some s, keys in _pf_mtcpsc_keys
	d := object.get(o.value, s, null)
	is_object(d)
	not _pf_marker(d)
	some k in keys
	object.get(d, k, "__pf_absent") == "__pf_absent"
}
