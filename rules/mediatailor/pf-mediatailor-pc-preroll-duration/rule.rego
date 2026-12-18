package cdk_preflight

import rego.v1

# PutPlaybackConfiguration: LivePreRollConfiguration.MaxDurationSeconds "must be greater than 0" and "must not
# exceed 3600" (api-probe 2026-12-17; the schema gives no range).
_pf_mtprd_out(n) if n < 1

_pf_mtprd_out(n) if n > 3600

violation contains make_diag_full("pf-mediatailor-pc-preroll-duration", "ERROR", name,
	"Properties.LivePreRollConfiguration.MaxDurationSeconds",
	sprintf("LivePreRollConfiguration.MaxDurationSeconds is %v; MediaTailor accepts 1 to 3600 seconds", [n]),
	"Set MaxDurationSeconds between 1 and 3600",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html") if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	n := _pf_tonum(_pf_lit(name, "Properties.LivePreRollConfiguration.MaxDurationSeconds"))
	_pf_mtprd_out(n)
}
