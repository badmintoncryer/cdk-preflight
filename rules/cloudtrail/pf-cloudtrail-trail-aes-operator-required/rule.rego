package cdk_preflight

import rego.v1

# 演算子のキーが 1 つも書かれていない（値が組み込み関数でもキーがあれば書いたことにする）
_pf_ctopreq_none(fs) if {
	every op in _pf_ctlib_ops {
		object.get(fs, op, "__pf_absent") == "__pf_absent"
	}
}

violation contains make_diag_full("pf-cloudtrail-trail-aes-operator-required", "ERROR", name,
	"Properties.AdvancedEventSelectors.FieldSelectors",
	sprintf("the %v field selector of advanced event selector %v has no operator; PutEventSelectors rejects it with \"One or more of the selectors for the %v field is empty\"", [fld, i, fld]),
	"Give the field selector one operator with at least one value (Equals, NotEquals, StartsWith, NotStartsWith, EndsWith or NotEndsWith; eventCategory, readOnly and resources.type take only Equals), or remove the field selector",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudtrail-trail-advancedfieldselector.html") if {
	some name in resources_of_type("AWS::CloudTrail::Trail")
	some i, s in _pf_ctlib_aes(name)
	some fs in _pf_ctlib_field_selectors(s)
	is_object(fs)
	fld := object.get(fs, "Field", null)
	is_string(fld)
	_pf_ctopreq_none(fs)
}
