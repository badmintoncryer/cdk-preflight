package cdk_preflight

import rego.v1

# Registry schema: AdditionalEventTypes "is valid only when ReportingMode is INSIGHTS. MediaTailor rejects
# the request if you specify a value while ReportingMode is DISABLED". An empty list is accepted (api-probe
# 2026-12-17).
violation contains make_diag_full("pf-mediatailor-pc-beaconing-events-disabled", "ERROR", name,
	"Properties.BeaconingConfiguration.ClientSide.AdditionalEventTypes",
	"BeaconingConfiguration.ClientSide sets AdditionalEventTypes with ReportingMode DISABLED; MediaTailor rejects the playback configuration",
	"Remove AdditionalEventTypes, or set ReportingMode to INSIGHTS to report MUTE / UNMUTE / PAUSE / SKIP events",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html") if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	_pf_lit(name, "Properties.BeaconingConfiguration.ClientSide.ReportingMode") == "DISABLED"
	_pf_unconditional_list(name, "Properties.BeaconingConfiguration.ClientSide.AdditionalEventTypes")
	count(flatten_list(name, "Properties.BeaconingConfiguration.ClientSide.AdditionalEventTypes")) > 0
}
