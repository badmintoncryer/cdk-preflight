package cdk_preflight

import rego.v1

# Not documented: the reference gives MediaStreamName no pattern. AddFlowMediaStreams states the rule.
violation contains make_diag_full("pf-mediaconnect-media-stream-name-characters", "ERROR", s.name,
	sprintf("%s.MediaStreamName", [s.at]),
	msg,
	"Replace spaces and other characters with - or _, and trim them from both ends; the Description field takes free text",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediaconnect-flowmediastream.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	v := s.o.MediaStreamName
	is_string(v)
	not input.resources[v]
	not regex.match(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?$`, v)
	msg := sprintf("MediaStreamName is \"%s\"; it may hold only letters, digits, hyphens and underscores, and must start and end with a letter or digit", [v])
}
