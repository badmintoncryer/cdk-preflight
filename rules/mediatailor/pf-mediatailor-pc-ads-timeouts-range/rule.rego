package cdk_preflight

import rego.v1

# PutPlaybackConfiguration ranges for AdsPersonalizationTimeouts (api-probe 2026-12-17; the schema gives none):
# every field "must be greater than 249"; AdsRequestTimeoutMilliseconds "must not exceed 6000", the other four
# "must not exceed 10000".
_pf_mtatr_limits := {
	"AdsRequestTimeoutMilliseconds": 6000,
	"LiveMaximumAdsPersonalizationTimeMilliseconds": 10000,
	"VodMaximumAdsPersonalizationTimeMilliseconds": 10000,
	"PrefetchAdsRequestTimeoutMilliseconds": 10000,
	"PrefetchMaximumAdsPersonalizationTimeMilliseconds": 10000,
}

_pf_mtatr_out(n, _) if n < 250

_pf_mtatr_out(n, mx) if n > mx

violation contains make_diag_full("pf-mediatailor-pc-ads-timeouts-range", "ERROR", name,
	concat(".", ["Properties.AdsPersonalizationTimeouts", k]),
	sprintf("AdsPersonalizationTimeouts.%s is %v; MediaTailor accepts 250 to %d milliseconds", [k, n, mx]),
	sprintf("Set %s between 250 and %d", [k, mx]),
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html") if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	some k, mx in _pf_mtatr_limits
	n := _pf_tonum(_pf_lit(name, concat(".", ["Properties.AdsPersonalizationTimeouts", k])))
	_pf_mtatr_out(n, mx)
}
