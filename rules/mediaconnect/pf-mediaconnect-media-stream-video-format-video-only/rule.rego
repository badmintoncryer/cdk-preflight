package cdk_preflight

import rego.v1

# FlowMediaStream.VideoFormat: "rejected for other media stream types" (registry schema prose).
violation contains make_diag_full("pf-mediaconnect-media-stream-video-format-video-only", "ERROR", s.name,
	sprintf("%s.VideoFormat", [s.at]),
	msg,
	"Remove VideoFormat, or set MediaStreamType to video if this is the picture",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediaconnect-flowmediastream.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	t in {"audio", "ancillary-data"}
	_pf_mclib_has(s.o, "VideoFormat")
	msg := sprintf("VideoFormat is set on a media stream of type %s; only a video stream has a resolution", [t])
}
