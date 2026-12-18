package cdk_preflight

import rego.v1

# PutPlaybackConfiguration: "FunctionMapping event name 'NOPE' is not supported. Valid event names are:
# PRE_SESSION_INITIALIZATION, PRE_ADS_REQUEST, POST_ADS_RESPONSE, PRE_MANIFEST_INSERTION, POST_ORIGIN_RESPONSE."
# (api-probe 2026-12-17). WARN: the lifecycle hooks are a set AWS can grow.
violation contains make_diag_full("pf-mediatailor-pc-function-mapping-key", "WARN", name,
	"Properties.FunctionMapping",
	sprintf("FunctionMapping key '%s' is not a MediaTailor lifecycle event; MediaTailor rejects the playback configuration", [k]),
	"Use PRE_SESSION_INITIALIZATION, PRE_ADS_REQUEST, POST_ADS_RESPONSE, PRE_MANIFEST_INSERTION or POST_ORIGIN_RESPONSE as the key",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html") if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	o := object.get(input.resources[name], ["properties", "FunctionMapping"], null)
	is_object(o)
	not _pf_marker(o)
	some k, _ in o
	not k in {"PRE_SESSION_INITIALIZATION", "PRE_ADS_REQUEST", "POST_ADS_RESPONSE", "PRE_MANIFEST_INSERTION", "POST_ORIGIN_RESPONSE"}
}
