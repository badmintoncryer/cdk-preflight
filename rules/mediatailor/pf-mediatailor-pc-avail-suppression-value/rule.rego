package cdk_preflight

import rego.v1

# PutPlaybackConfiguration rejects an AvailSuppression.Value that is not three colon-separated numbers
# with "availSuppressionConfig format is incorrect. Format must be in the form of hh:mm:ss." (api-probe
# 2026-12-17: "45", "00:45", "00:00:00:00", "-1:00:00", "12:00:00.5" and a trailing space are rejected;
# "0:0:0", "99:99:99" and "" are accepted, so only the shape is checked, not the ranges).
violation contains make_diag_full("pf-mediatailor-pc-avail-suppression-value", "ERROR", name,
	"Properties.AvailSuppression.Value",
	sprintf("AvailSuppression.Value '%s' is not hh:mm:ss; MediaTailor rejects the playback configuration", [v]),
	"Write AvailSuppression.Value as hh:mm:ss, e.g. 00:45:00 for 45 minutes behind the live edge",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html") if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	v := _pf_lit(name, "Properties.AvailSuppression.Value")
	is_string(v)
	v != ""
	not regex.match(`^[0-9]+:[0-9]+:[0-9]+$`, v)
}
