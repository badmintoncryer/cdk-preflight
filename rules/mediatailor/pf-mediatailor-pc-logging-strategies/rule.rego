package cdk_preflight

import rego.v1

# LogConfiguration.EnabledLoggingStrategies has no enum in the registry schema; ConfigureLogsForPlaybackConfiguration
# answers "You are using an invalid value for EnabledLoggingStrategies" for anything but LEGACY_CLOUDWATCH and
# VENDED_LOGS (api-probe 2026-12-17; the API model's enum). WARN: logging strategies are a set AWS can grow.
violation contains make_diag_full("pf-mediatailor-pc-logging-strategies", "WARN", name,
	"Properties.LogConfiguration.EnabledLoggingStrategies",
	sprintf("EnabledLoggingStrategies entry \"%v\" is not LEGACY_CLOUDWATCH or VENDED_LOGS (case-sensitive); MediaTailor rejects the log configuration", [v]),
	"Use LEGACY_CLOUDWATCH (logs straight to CloudWatch Logs) or VENDED_LOGS (CloudWatch vended logs to a delivery destination), in upper case",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html") if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	some it in flatten_list(name, "Properties.LogConfiguration.EnabledLoggingStrategies")
	v := it.value
	_pf_is_lit(v)
	is_string(v)
	not v in {"LEGACY_CLOUDWATCH", "VENDED_LOGS"}
}
