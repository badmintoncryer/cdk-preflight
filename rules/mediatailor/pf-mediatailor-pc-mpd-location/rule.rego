package cdk_preflight

import rego.v1

# DashConfiguration.MpdLocation has no enum in the registry schema; PutPlaybackConfiguration answers
# "MpdLocation has an invalid value. Accepted values are: ['EMT_DEFAULT', 'DISABLED']" (case-sensitive,
# api-probe 2026-12-17: "disabled" and "FOO" are rejected).
violation contains make_diag_full("pf-mediatailor-pc-mpd-location", "ERROR", name,
	"Properties.DashConfiguration.MpdLocation",
	sprintf("DashConfiguration.MpdLocation '%s' is not EMT_DEFAULT or DISABLED; MediaTailor rejects the playback configuration", [v]),
	"Set MpdLocation to EMT_DEFAULT (include the Location tag) or DISABLED, in upper case",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html") if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	v := _pf_lit(name, "Properties.DashConfiguration.MpdLocation")
	is_string(v)
	not v in {"EMT_DEFAULT", "DISABLED"}
}
