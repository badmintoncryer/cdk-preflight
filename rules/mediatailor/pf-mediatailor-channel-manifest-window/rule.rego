package cdk_preflight

import rego.v1

# CreateChannel ranges (api-probe 2026-12-17, the schema states them only in prose): "manifestWindowSeconds must
# be between 30 and 3600." (HLS and DASH), "minBufferTimeSeconds / minUpdatePeriodSeconds /
# suggestedPresentationDelaySeconds must be between 2 and 60.". A DashPlaylistSettings without one of its four
# values is pf-mediatailor-channel-dash-settings-complete (the CloudFormation handler fails before the API).
_pf_mtcmw_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html"

_pf_mtcmw_out(n, lo, _) if n < lo

_pf_mtcmw_out(n, _, hi) if n > hi

violation contains make_diag_full("pf-mediatailor-channel-manifest-window", "ERROR", name,
	concat(".", [o.path, s, "ManifestWindowSeconds"]),
	sprintf("%s.ManifestWindowSeconds is %v; MediaTailor accepts 30 to 3600 seconds", [s, n]),
	"Set ManifestWindowSeconds between 30 and 3600",
	_pf_mtcmw_url) if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	some o in _pf_mediatailorlib_outputs(name)
	some s in ["HlsPlaylistSettings", "DashPlaylistSettings"]
	n := _pf_tonum(_pf_lit(name, concat(".", [o.path, s, "ManifestWindowSeconds"])))
	_pf_mtcmw_out(n, 30, 3600)
}

violation contains make_diag_full("pf-mediatailor-channel-manifest-window", "ERROR", name,
	concat(".", [o.path, "DashPlaylistSettings", k]),
	sprintf("DashPlaylistSettings.%s is %v; MediaTailor accepts 2 to 60 seconds", [k, n]),
	sprintf("Set %s between 2 and 60", [k]),
	_pf_mtcmw_url) if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	some o in _pf_mediatailorlib_outputs(name)
	some k in ["MinBufferTimeSeconds", "MinUpdatePeriodSeconds", "SuggestedPresentationDelaySeconds"]
	n := _pf_tonum(_pf_lit(name, concat(".", [o.path, "DashPlaylistSettings", k])))
	_pf_mtcmw_out(n, 2, 60)
}
