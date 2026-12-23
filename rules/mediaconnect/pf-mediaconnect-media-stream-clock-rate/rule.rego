package cdk_preflight

import rego.v1

# FlowMediaStream.ClockRate: "If the media stream type is video or ancillary data, set this value to 90000. If
# the media stream type is audio, set this value to either 48000 or 96000." An omitted ClockRate is accepted.
violation contains make_diag_full("pf-mediaconnect-media-stream-clock-rate", "ERROR", s.name,
	sprintf("%s.ClockRate", [s.at]),
	msg,
	"Set ClockRate to 90000 for video and ancillary-data, to 48000 or 96000 for audio, or leave it out",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediaconnect-flowmediastream.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	ok := {"video": [90000], "ancillary-data": [90000], "audio": [48000, 96000]}[t]
	r := _pf_onum(s.o, "ClockRate")
	not r in ok
	msg := sprintf("ClockRate is %v on a media stream of type %s; MediaConnect accepts only %s", [r, t, concat(" or ", [sprintf("%d", [x]) | some x in ok])])
}
