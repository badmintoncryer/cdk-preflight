package cdk_preflight

import rego.v1

_pf_mc_jt_output_container_required_url := "https://docs.aws.amazon.com/mediaconvert/latest/apireference/jobtemplates.html"

# Preset を名指ししない出力（リテラル）
_pf_mcjoc_out contains {"rn": rn, "i": i, "j": j, "o": o} if {
	some rn in resources_of_type("AWS::MediaConvert::JobTemplate")
	s := _pf_mclib_settings(rn, "AWS::MediaConvert::JobTemplate")
	ogs := s.OutputGroups
	is_array(ogs)
	some i, g in ogs
	_pf_mclib_lit(g)
	outs := g.Outputs
	is_array(outs)
	some j, o in outs
	_pf_mclib_lit(o)
	object.get(o, "Preset", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-mediaconvert-jt-output-container-required", "ERROR", x.rn, sprintf("Properties.SettingsJson.OutputGroups.%d.Outputs.%d.ContainerSettings", [x.i, x.j]),
	sprintf("Output %d of output group %d has neither Preset nor ContainerSettings; an output must state its container", [x.j, x.i]),
	"Add ContainerSettings with a Container that the output group accepts (MP4 for a file group, M3U8 for HLS, CMFC for CMAF, MPD for DASH, ISMV for Microsoft Smooth), or name a preset in Preset",
	_pf_mc_jt_output_container_required_url) if {
	some x in _pf_mcjoc_out
	object.get(x.o, "ContainerSettings", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-mediaconvert-jt-output-container-required", "ERROR", x.rn, sprintf("Properties.SettingsJson.OutputGroups.%d.Outputs.%d.ContainerSettings.Container", [x.i, x.j]),
	sprintf("Output %d of output group %d has ContainerSettings without Container", [x.j, x.i]),
	"Set ContainerSettings.Container to a container that the output group accepts (MP4 for a file group, M3U8 for HLS, CMFC for CMAF, MPD for DASH, ISMV for Microsoft Smooth)",
	_pf_mc_jt_output_container_required_url) if {
	some x in _pf_mcjoc_out
	cs := x.o.ContainerSettings
	_pf_mclib_lit(cs)
	object.get(cs, "Container", "__pf_absent") == "__pf_absent"
}
