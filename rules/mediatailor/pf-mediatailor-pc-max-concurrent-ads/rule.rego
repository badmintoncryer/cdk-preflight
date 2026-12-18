package cdk_preflight

import rego.v1

# PutPlaybackConfiguration: MaxConcurrentAdsRequests "must be greater than 0" and "must not exceed 100"
# (api-probe 2026-12-17; the schema gives no range).
_pf_mtmca_out(n) if n < 1

_pf_mtmca_out(n) if n > 100

violation contains make_diag_full("pf-mediatailor-pc-max-concurrent-ads", "ERROR", name,
	"Properties.AdsPersonalizationConcurrency.MaxConcurrentAdsRequests",
	sprintf("MaxConcurrentAdsRequests is %v; MediaTailor accepts 1 to 100", [n]),
	"Set MaxConcurrentAdsRequests between 1 and 100",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html") if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	n := _pf_tonum(_pf_lit(name, "Properties.AdsPersonalizationConcurrency.MaxConcurrentAdsRequests"))
	_pf_mtmca_out(n)
}
