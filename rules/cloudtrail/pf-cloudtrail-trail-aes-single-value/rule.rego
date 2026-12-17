package cdk_preflight

import rego.v1

_pf_ctsingle_fields := {"eventCategory", "resources.type", "readOnly"}

# 値が全部文字列のときだけ数える（Fn::If の要素は印のオブジェクトで、デプロイ時に消えうる）
_pf_ctsingle_values(fs) := vs if {
	vs := _pf_ctlib_operator_values(fs, "Equals")
	every v in vs {
		is_string(v)
	}
}

violation contains make_diag_full("pf-cloudtrail-trail-aes-single-value", "ERROR", name,
	"Properties.AdvancedEventSelectors.FieldSelectors.Equals",
	sprintf("the %v field selector of advanced event selector %v has %v values %v; CloudTrail rejects it with \"The %v field can have a maximum of 1 values\"", [fld, i, count(vs), vs, fld]),
	sprintf("Keep one value in Equals and put each other %v value in an advanced event selector of its own (a trail takes up to 5 selectors and 500 condition values in total)", [fld]),
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudtrail-trail-advancedfieldselector.html") if {
	some name in resources_of_type("AWS::CloudTrail::Trail")
	some i, s in _pf_ctlib_aes(name)
	some fs in _pf_ctlib_field_selectors(s)
	fld := object.get(fs, "Field", null)
	fld in _pf_ctsingle_fields
	vs := _pf_ctsingle_values(fs)
	count(vs) > 1
}
