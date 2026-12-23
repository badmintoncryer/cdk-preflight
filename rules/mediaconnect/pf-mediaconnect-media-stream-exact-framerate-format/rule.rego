package cdk_preflight

import rego.v1

# Fmtp.ExactFramerate: "The frame rate for the video stream, in frames/second. For example: 60000/1001."
violation contains make_diag_full("pf-mediaconnect-media-stream-exact-framerate-format", "ERROR", s.name,
	sprintf("%s.Attributes.Fmtp.ExactFramerate", [s.at]),
	msg,
	"Write the exact ratio: 24000/1001 for 23.98, 30000/1001 for 29.97, 60000/1001 for 59.94, or a whole number such as 25 or 50",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-mediaconnect-flowmediastream-fmtp.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	t == "video"
	v := _pf_mclib_fmtp(s.o).ExactFramerate
	is_string(v)
	not input.resources[v]
	not regex.match(`^[0-9]+(/[0-9]+)?$`, v)
	msg := sprintf("ExactFramerate is \"%s\"; MediaConnect takes a positive integer or a ratio of two integers, not a decimal", [v])
}
