package cdk_preflight

import rego.v1

# PutPlaybackConfiguration checks that its URLs are http(s) URLs (api-probe 2026-12-17): "example.com/v",
# "s3://bucket/v", "" and "not a url" -> "<Field> requires a valid URL: ...", "ftp://..." -> "Illegal protocol
# \"ftp\" for <Field>", measured on VideoContentSourceUrl, AdDecisionServerUrl, SlateAdUrl, Bumper.StartUrl,
# CdnConfiguration.AdSegmentUrlPrefix and LivePreRollConfiguration.AdDecisionServerUrl. "http://..." and a
# URL with [session.*] / [player_params.*] variables in the query are accepted. Only the scheme is judged.
_pf_mturl_paths := [
	"Properties.VideoContentSourceUrl",
	"Properties.AdDecisionServerUrl",
	"Properties.SlateAdUrl",
	"Properties.Bumper.StartUrl",
	"Properties.CdnConfiguration.AdSegmentUrlPrefix",
	"Properties.LivePreRollConfiguration.AdDecisionServerUrl",
]

violation contains make_diag_full("pf-mediatailor-pc-url-valid", "ERROR", name, p,
	sprintf("%s '%s' is not an http:// or https:// URL; MediaTailor rejects the playback configuration", [substring(p, 11, -1), v]),
	"Write the full URL with its scheme, e.g. https://example.com/path; MediaTailor accepts only http and https",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html") if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	some p in _pf_mturl_paths
	v := _pf_lit(name, p)
	is_string(v)
	not regex.match(`^[hH][tT][tT][pP][sS]?://[^/?#\s]`, v)
}
