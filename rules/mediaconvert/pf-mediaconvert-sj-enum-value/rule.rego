package cdk_preflight

import rego.v1

_pf_mc_sj_enum_value_url := "https://docs.aws.amazon.com/mediaconvert/latest/apireference/presets.html"

_pf_mcsje_codecs := {
	"AV1", "AVC_INTRA", "FRAME_CAPTURE", "GIF", "H_264", "H_265", "MPEG2",
	"PASSTHROUGH", "PRORES", "UNCOMPRESSED", "VC3", "VP8", "VP9", "XAVC",
}

_pf_mcsje_containers := {
	"F4V", "GIF", "ISMV", "M2TS", "M3U8", "CMFC", "MOV", "MP4", "MPD", "MXF", "OGG", "WEBM", "RAW", "Y4M",
}

violation contains make_diag_full("pf-mediaconvert-sj-enum-value", "WARN", rn, "Properties.SettingsJson.VideoDescription.CodecSettings.Codec",
	sprintf("VideoDescription.CodecSettings.Codec is %s; the service accepts only its listed video codecs", [c]),
	"Use one of AV1, AVC_INTRA, FRAME_CAPTURE, GIF, H_264, H_265, MPEG2, PASSTHROUGH, PRORES, UNCOMPRESSED, VC3, VP8, VP9, XAVC", _pf_mc_sj_enum_value_url) if {
	some rn in resources_of_type("AWS::MediaConvert::Preset")
	c := _pf_mclib_codec(rn)
	not c in _pf_mcsje_codecs
}

violation contains make_diag_full("pf-mediaconvert-sj-enum-value", "WARN", rn, "Properties.SettingsJson.ContainerSettings.Container",
	sprintf("ContainerSettings.Container is %s; the service accepts only its listed containers", [c]),
	"Use one of F4V, GIF, ISMV, M2TS, M3U8, CMFC, MOV, MP4, MPD, MXF, OGG, WEBM, RAW, Y4M", _pf_mc_sj_enum_value_url) if {
	some rn in resources_of_type("AWS::MediaConvert::Preset")
	c := _pf_mclib_container(rn)
	not c in _pf_mcsje_containers
}

# JobTemplate: 各出力の VideoDescription.CodecSettings.Codec と ContainerSettings.Container（プリセットと同じ列挙）
_pf_mcsje_jt_out contains {"rn": grp.rn, "i": grp.i, "j": j, "o": o} if {
	some grp in _pf_mclib_groups
	outs := grp.g.Outputs
	is_array(outs)
	some j, o in outs
	_pf_mclib_lit(o)
}

violation contains make_diag_full("pf-mediaconvert-sj-enum-value", "WARN", x.rn, sprintf("Properties.SettingsJson.OutputGroups.%d.Outputs.%d.VideoDescription.CodecSettings.Codec", [x.i, x.j]),
	sprintf("VideoDescription.CodecSettings.Codec of output %d in output group %d is %s; the service accepts only its listed video codecs", [x.j, x.i, c]),
	"Use one of AV1, AVC_INTRA, FRAME_CAPTURE, GIF, H_264, H_265, MPEG2, PASSTHROUGH, PRORES, UNCOMPRESSED, VC3, VP8, VP9, XAVC", _pf_mc_sj_enum_value_url) if {
	some x in _pf_mcsje_jt_out
	vd := x.o.VideoDescription
	_pf_mclib_lit(vd)
	cs := vd.CodecSettings
	_pf_mclib_lit(cs)
	c := cs.Codec
	is_string(c)
	not c in _pf_mcsje_codecs
}

violation contains make_diag_full("pf-mediaconvert-sj-enum-value", "WARN", x.rn, sprintf("Properties.SettingsJson.OutputGroups.%d.Outputs.%d.ContainerSettings.Container", [x.i, x.j]),
	sprintf("ContainerSettings.Container of output %d in output group %d is %s; the service accepts only its listed containers", [x.j, x.i, c]),
	"Use one of F4V, GIF, ISMV, M2TS, M3U8, CMFC, MOV, MP4, MPD, MXF, OGG, WEBM, RAW, Y4M", _pf_mc_sj_enum_value_url) if {
	some x in _pf_mcsje_jt_out
	cont := x.o.ContainerSettings
	_pf_mclib_lit(cont)
	c := cont.Container
	is_string(c)
	not c in _pf_mcsje_containers
}
