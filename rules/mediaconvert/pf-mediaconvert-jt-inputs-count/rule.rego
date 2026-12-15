package cdk_preflight

import rego.v1

_pf_mc_jt_inputs_count_url := "https://docs.aws.amazon.com/mediaconvert/latest/apireference/jobtemplates.html"

# ジョブテンプレートの Inputs はちょうど 1 つ（2 つ目以降の入力はテンプレートを使うジョブ側に書く）。
# 数の上限は _pf_countable_items で Fn::If / Ref のリストを外す（下限 == 0 はガード不要）。
violation contains make_diag_full("pf-mediaconvert-jt-inputs-count", "ERROR", rn, "Properties.SettingsJson.Inputs",
	sprintf("SettingsJson.Inputs has %d entries; a job template holds at most one input", [count(ins)]),
	"Keep one entry in the job template's Inputs and add the other inputs to each job that uses the template (CreateJob Settings.Inputs); a job template cannot carry them",
	_pf_mc_jt_inputs_count_url) if {
	some rn in resources_of_type("AWS::MediaConvert::JobTemplate")
	s := _pf_mclib_settings(rn, "AWS::MediaConvert::JobTemplate")
	ins := s.Inputs
	_pf_countable_items(ins)
	count(ins) > 1
}

violation contains make_diag_full("pf-mediaconvert-jt-inputs-count", "ERROR", rn, "Properties.SettingsJson.Inputs",
	"SettingsJson.Inputs is an empty list; a job template that writes Inputs must hold one input",
	"Add one input (for example its AudioSelectors and selectors), or leave Inputs out of the job template so that each job supplies it",
	_pf_mc_jt_inputs_count_url) if {
	some rn in resources_of_type("AWS::MediaConvert::JobTemplate")
	s := _pf_mclib_settings(rn, "AWS::MediaConvert::JobTemplate")
	ins := s.Inputs
	is_array(ins)
	count(ins) == 0
}
