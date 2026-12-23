package cdk_preflight

import rego.v1

# Fmtp.ChannelOrder and Attributes.Lang: "Can only be specified for an audio media stream" (registry schema
# prose). The other two directions are not documented; AddFlowMediaStreams names each key it rejects.
violation contains make_diag_full("pf-mediaconnect-media-stream-attributes-by-type", "ERROR", s.name,
	sprintf("%s.Attributes.Fmtp", [s.at]),
	msg,
	"Keep only ChannelOrder (and Lang beside Fmtp) on an audio stream; move the video parameters to the video stream",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-mediaconnect-flowmediastream-fmtp.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	t == "audio"
	f := _pf_mclib_fmtp(s.o)
	bad := [k | some k in ["ExactFramerate", "Colorimetry", "ScanMode", "Tcs", "Range", "Par"]; _pf_mclib_has(f, k)]
	count(bad) > 0
	msg := sprintf("The audio media stream sets Fmtp.%s, which only a video stream has", [concat(", ", bad)])
}

violation contains make_diag_full("pf-mediaconnect-media-stream-attributes-by-type", "ERROR", s.name,
	sprintf("%s.Attributes", [s.at]),
	msg,
	"Remove it from the video stream; ChannelOrder and Lang belong to the audio stream",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-mediaconnect-flowmediastream-fmtp.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	t == "video"
	bad := array.concat([k | some k in ["ChannelOrder"]; _pf_mclib_has(_pf_mclib_fmtp(s.o), k)], [k | some k in ["Lang"]; _pf_mclib_has(s.o.Attributes, k)])
	count(bad) > 0
	msg := sprintf("The video media stream sets %s, which only an audio stream has", [concat(", ", bad)])
}

violation contains make_diag_full("pf-mediaconnect-media-stream-attributes-by-type", "ERROR", s.name,
	sprintf("%s.Attributes", [s.at]),
	msg,
	"Remove Attributes from the ancillary-data stream",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-mediaconnect-flowmediastream-fmtp.html") if {
	some s in _pf_mclib_streams
	t := _pf_mclib_type(s.o)
	t == "ancillary-data"
	keys := [k | some k, _ in s.o.Attributes; _pf_mclib_has(s.o.Attributes, k)]
	_pf_mclib_obj(s.o.Attributes)
	count(keys) > 0
	msg := sprintf("The ancillary-data media stream sets Attributes (%s); a stream of this type takes none", [concat(", ", keys)])
}
