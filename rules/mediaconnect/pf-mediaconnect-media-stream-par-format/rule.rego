package cdk_preflight

import rego.v1

# Fmtp.Par: "The pixel aspect ratio (PAR) of the video."
violation contains make_diag_full("pf-mediaconnect-media-stream-par-format", "ERROR", s.name,
	sprintf("%s.Attributes.Fmtp.Par", [s.at]),
	msg,
	"Write the pixel aspect ratio as width:height, 1:1 for square pixels (this is the shape of a pixel, not the 16:9 of the picture)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-mediaconnect-flowmediastream-fmtp.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	t == "video"
	v := _pf_mclib_fmtp(s.o).Par
	is_string(v)
	not input.resources[v]
	not regex.match(`^[0-9]+:[0-9]+$`, v)
	msg := sprintf("Par is \"%s\"; MediaConnect takes two positive integers separated by a colon", [v])
}
