package cdk_preflight

import rego.v1

# PutPlaybackConfiguration: "AdsPersonalizationTimeouts.AdsRequestTimeoutMilliseconds and
# AdsPersonalizationTimeouts.LiveMaximumAdsPersonalizationTimeMilliseconds must both be set or both be unset."
# (the same for VodMaximum...), and "PrefetchAdsRequestTimeoutMilliseconds and
# PrefetchMaximumAdsPersonalizationTimeMilliseconds must both be set or both be unset." (api-probe 2026-12-17).
_pf_mtatt_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html"

_pf_mtatt_obj(name) := o if {
	o := object.get(input.resources[name], ["properties", "AdsPersonalizationTimeouts"], null)
	is_object(o)
	not _pf_marker(o)
}

_pf_mtatt_present(o, k) if object.get(o, k, "__pf_absent") != "__pf_absent"

_pf_mtatt_live := ["AdsRequestTimeoutMilliseconds", "LiveMaximumAdsPersonalizationTimeMilliseconds", "VodMaximumAdsPersonalizationTimeMilliseconds"]

_pf_mtatt_prefetch := ["PrefetchAdsRequestTimeoutMilliseconds", "PrefetchMaximumAdsPersonalizationTimeMilliseconds"]

violation contains make_diag_full("pf-mediatailor-pc-ads-timeouts-together", "ERROR", name,
	concat(".", ["Properties.AdsPersonalizationTimeouts", missing]),
	sprintf("AdsPersonalizationTimeouts sets %s but not %s; MediaTailor needs AdsRequestTimeoutMilliseconds, LiveMaximumAdsPersonalizationTimeMilliseconds and VodMaximumAdsPersonalizationTimeMilliseconds all set or all unset", [concat(", ", set_), missing]),
	"Set all three of AdsRequestTimeoutMilliseconds, LiveMaximumAdsPersonalizationTimeMilliseconds and VodMaximumAdsPersonalizationTimeMilliseconds (defaults 3000, 10000, 10000), or none",
	_pf_mtatt_url) if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	o := _pf_mtatt_obj(name)
	set_ := [k | some k in _pf_mtatt_live; _pf_mtatt_present(o, k)]
	count(set_) > 0
	some missing in _pf_mtatt_live
	not _pf_mtatt_present(o, missing)
}

violation contains make_diag_full("pf-mediatailor-pc-ads-timeouts-together", "ERROR", name,
	concat(".", ["Properties.AdsPersonalizationTimeouts", missing]),
	sprintf("AdsPersonalizationTimeouts sets %s but not %s; MediaTailor needs both prefetch timeouts set or both unset", [k, missing]),
	"Set both PrefetchAdsRequestTimeoutMilliseconds and PrefetchMaximumAdsPersonalizationTimeMilliseconds, or neither",
	_pf_mtatt_url) if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	o := _pf_mtatt_obj(name)
	some k in _pf_mtatt_prefetch
	_pf_mtatt_present(o, k)
	some missing in _pf_mtatt_prefetch
	not _pf_mtatt_present(o, missing)
}
