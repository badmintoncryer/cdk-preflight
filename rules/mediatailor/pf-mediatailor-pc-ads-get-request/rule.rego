package cdk_preflight

import rego.v1

# PutPlaybackConfiguration rejects a GET request to the ad decision server that is compressed or has a body
# (api-probe 2026-12-17: "HTTP request method GET cannot have a compression method other than NONE",
# "HTTP request method GET cannot have a body"). With HttpMethod omitted both are accepted, so the rule
# fires only on a literal GET.
_pf_mtagr_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html"

violation contains make_diag_full("pf-mediatailor-pc-ads-get-request", "ERROR", name,
	"Properties.AdDecisionServerConfiguration.HttpRequest.CompressRequest",
	sprintf("the ad decision server request uses GET with CompressRequest %s; MediaTailor rejects the playback configuration (GET cannot have a compression method other than NONE)", [c]),
	"Set HttpMethod to POST to send a compressed body, or set CompressRequest to NONE",
	_pf_mtagr_url) if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	_pf_lit(name, "Properties.AdDecisionServerConfiguration.HttpRequest.HttpMethod") == "GET"
	c := _pf_lit(name, "Properties.AdDecisionServerConfiguration.HttpRequest.CompressRequest")
	is_string(c)
	c != "NONE"
}

violation contains make_diag_full("pf-mediatailor-pc-ads-get-request", "ERROR", name,
	"Properties.AdDecisionServerConfiguration.HttpRequest.Body",
	"the ad decision server request uses GET with a Body; MediaTailor rejects the playback configuration (GET cannot have a body)",
	"Set HttpMethod to POST to send a body, or remove Body and pass the values as query parameters in AdDecisionServerUrl",
	_pf_mtagr_url) if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	_pf_lit(name, "Properties.AdDecisionServerConfiguration.HttpRequest.HttpMethod") == "GET"
	b := _pf_lit(name, "Properties.AdDecisionServerConfiguration.HttpRequest.Body")
	is_string(b)
	b != ""
}
