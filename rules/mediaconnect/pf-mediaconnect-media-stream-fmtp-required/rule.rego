package cdk_preflight

import rego.v1

# Not documented: the reference marks Attributes and every Fmtp key as optional. AddFlowMediaStreams and
# CreateFlow reject a video stream without any one of the six keys and an audio stream without ChannelOrder.
violation contains make_diag_full("pf-mediaconnect-media-stream-fmtp-required", "ERROR", s.name,
	sprintf("%s.Attributes.Fmtp", [s.at]),
	msg,
	"Set all of ExactFramerate, Colorimetry, ScanMode, Tcs, Range and Par for video (for example 60000/1001, BT709, progressive, SDR, NARROW, 1:1), or ChannelOrder for audio (for example SMPTE2110.(ST) for stereo)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-mediaconnect-flowmediastream-fmtp.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	need := {"video": ["ExactFramerate", "Colorimetry", "ScanMode", "Tcs", "Range", "Par"], "audio": ["ChannelOrder"]}[t]
	f := _pf_mclib_fmtp(s.o)
	missing := [k | some k in need; _pf_mclib_lacks(f, k)]
	count(missing) > 0
	msg := sprintf("The %s media stream lacks Attributes.Fmtp.%s; MediaConnect has no default for it", [t, concat(", ", missing)])
}
