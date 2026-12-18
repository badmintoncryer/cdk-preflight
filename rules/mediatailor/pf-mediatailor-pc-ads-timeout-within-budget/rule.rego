package cdk_preflight

import rego.v1

# PutPlaybackConfiguration: "AdsPersonalizationTimeouts.AdsRequestTimeoutMilliseconds must not exceed
# AdsPersonalizationTimeouts.LiveMaximumAdsPersonalizationTimeMilliseconds." and the same for the prefetch pair
# (api-probe 2026-12-17; equal values are accepted).
_pf_mtatb_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html"

_pf_mtatb_num(name, k) := _pf_tonum(_pf_lit(name, concat(".", ["Properties.AdsPersonalizationTimeouts", k])))

violation contains make_diag_full("pf-mediatailor-pc-ads-timeout-within-budget", "ERROR", name,
	"Properties.AdsPersonalizationTimeouts.AdsRequestTimeoutMilliseconds",
	sprintf("AdsRequestTimeoutMilliseconds %v exceeds %s %v; MediaTailor rejects a single ADS request timeout longer than the time budget", [t, k, b]),
	"Lower AdsRequestTimeoutMilliseconds or raise the Live / Vod maximum personalization time so that the timeout fits in both",
	_pf_mtatb_url) if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	t := _pf_mtatb_num(name, "AdsRequestTimeoutMilliseconds")
	some k in ["LiveMaximumAdsPersonalizationTimeMilliseconds", "VodMaximumAdsPersonalizationTimeMilliseconds"]
	b := _pf_mtatb_num(name, k)
	t > b
}

violation contains make_diag_full("pf-mediatailor-pc-ads-timeout-within-budget", "ERROR", name,
	"Properties.AdsPersonalizationTimeouts.PrefetchAdsRequestTimeoutMilliseconds",
	sprintf("PrefetchAdsRequestTimeoutMilliseconds %v exceeds PrefetchMaximumAdsPersonalizationTimeMilliseconds %v; MediaTailor rejects the playback configuration", [t, b]),
	"Lower PrefetchAdsRequestTimeoutMilliseconds or raise PrefetchMaximumAdsPersonalizationTimeMilliseconds",
	_pf_mtatb_url) if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	t := _pf_mtatb_num(name, "PrefetchAdsRequestTimeoutMilliseconds")
	b := _pf_mtatb_num(name, "PrefetchMaximumAdsPersonalizationTimeMilliseconds")
	t > b
}
