package cdk_preflight

import rego.v1

# FlowMediaStream.VideoFormat: "Required for a video media stream" (registry schema prose; the schema
# requires neither).
violation contains make_diag_full("pf-mediaconnect-media-stream-video-format-required", "ERROR", s.name,
	sprintf("%s.VideoFormat", [s.at]),
	msg,
	"Set VideoFormat to the resolution of the source: 2160p, 1080p, 1080i, 720p or 480p",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediaconnect-flowmediastream.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	t == "video"
	_pf_mclib_lacks(s.o, "VideoFormat")
	msg := "The media stream is video but VideoFormat is not set; MediaConnect does not fill in a resolution"
}
