package cdk_preflight

import rego.v1

# Fmtp.ChannelOrder: "The format of the audio channel." The service lists eight groups; only the notation is
# checked here, so a group added later does not turn into a false positive.
violation contains make_diag_full("pf-mediaconnect-media-stream-channel-order-format", "ERROR", s.name,
	sprintf("%s.Attributes.Fmtp.ChannelOrder", [s.at]),
	msg,
	"Use SMPTE2110.(M) for mono, SMPTE2110.(ST) for stereo, SMPTE2110.(51) for 5.1 or SMPTE2110.(71) for 7.1",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-mediaconnect-flowmediastream-fmtp.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	t == "audio"
	v := _pf_mclib_fmtp(s.o).ChannelOrder
	is_string(v)
	not input.resources[v]
	not startswith(v, "SMPTE2110.(")
	msg := sprintf("ChannelOrder is \"%s\"; MediaConnect takes only the SMPTE ST 2110-30 notation, SMPTE2110.(<group>)", [v])
}
