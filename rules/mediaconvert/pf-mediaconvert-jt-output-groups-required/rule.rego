package cdk_preflight

import rego.v1

_pf_mc_jt_output_groups_required_url := "https://docs.aws.amazon.com/mediaconvert/latest/apireference/jobtemplates.html"

_pf_mcjog_fix := "Add at least one output group with at least one output (for example a FILE_GROUP_SETTINGS group with an MP4 output) to SettingsJson.OutputGroups"

# SettingsJson に OutputGroups が無い（省略は生の properties でだけ確かめられる）
violation contains make_diag_full("pf-mediaconvert-jt-output-groups-required", "ERROR", rn, "Properties.SettingsJson.OutputGroups",
	"SettingsJson has no OutputGroups; a job template needs at least one output group",
	_pf_mcjog_fix, _pf_mc_jt_output_groups_required_url) if {
	some rn in resources_of_type("AWS::MediaConvert::JobTemplate")
	s := _pf_mclib_settings(rn, "AWS::MediaConvert::JobTemplate")
	object.get(s, "OutputGroups", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-mediaconvert-jt-output-groups-required", "ERROR", rn, "Properties.SettingsJson.OutputGroups",
	"SettingsJson.OutputGroups is an empty list; a job template needs at least one output group",
	_pf_mcjog_fix, _pf_mc_jt_output_groups_required_url) if {
	some rn in resources_of_type("AWS::MediaConvert::JobTemplate")
	s := _pf_mclib_settings(rn, "AWS::MediaConvert::JobTemplate")
	ogs := s.OutputGroups
	is_array(ogs)
	count(ogs) == 0
}

# 出力グループに Outputs が無い、または空
violation contains make_diag_full("pf-mediaconvert-jt-output-groups-required", "ERROR", grp.rn, sprintf("Properties.SettingsJson.OutputGroups.%d.Outputs", [grp.i]),
	sprintf("Output group %d has no Outputs; every output group needs at least one output", [grp.i]),
	_pf_mcjog_fix, _pf_mc_jt_output_groups_required_url) if {
	some grp in _pf_mcjog_groups
	object.get(grp.g, "Outputs", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-mediaconvert-jt-output-groups-required", "ERROR", grp.rn, sprintf("Properties.SettingsJson.OutputGroups.%d.Outputs", [grp.i]),
	sprintf("Output group %d has an empty Outputs list; every output group needs at least one output", [grp.i]),
	_pf_mcjog_fix, _pf_mc_jt_output_groups_required_url) if {
	some grp in _pf_mcjog_groups
	outs := grp.g.Outputs
	is_array(outs)
	count(outs) == 0
}

# リテラルの出力グループ（OutputGroupSettings の形は問わない）
_pf_mcjog_groups contains {"rn": rn, "i": i, "g": g} if {
	some rn in resources_of_type("AWS::MediaConvert::JobTemplate")
	s := _pf_mclib_settings(rn, "AWS::MediaConvert::JobTemplate")
	ogs := s.OutputGroups
	is_array(ogs)
	some i, g in ogs
	_pf_mclib_lit(g)
}
