package cdk_preflight

import rego.v1

# 同じ名前: どちらも名前を書いていないか、どちらも同じ文字列。名前が組み込み関数なら判定しない
_pf_ctdupsel_same_name(a, b) if {
	object.get(a, "Name", "__pf_absent") == "__pf_absent"
	object.get(b, "Name", "__pf_absent") == "__pf_absent"
}

_pf_ctdupsel_same_name(a, b) if {
	n := object.get(a, "Name", null)
	is_string(n)
	object.get(b, "Name", null) == n
}

# フィールドセレクタの集合（順序は見ない）。値が全部文字列のときだけ
_pf_ctdupsel_set(s) := out if {
	fss := _pf_ctlib_field_selectors(s)
	count(fss) > 0
	every fs in fss {
		_pf_ctdupsel_literal(fs)
	}
	out := {fs | some fs in fss}
}

_pf_ctdupsel_literal(fs) if {
	is_object(fs)
	is_string(object.get(fs, "Field", null))
	every k, v in fs {
		_pf_ctdupsel_literal_value(k, v)
	}
}

_pf_ctdupsel_literal_value("Field", v) if is_string(v)

_pf_ctdupsel_literal_value(k, v) if {
	k in _pf_ctlib_ops
	is_array(v)
	every x in v {
		is_string(x)
	}
}

violation contains make_diag_full("pf-cloudtrail-trail-aes-duplicate-selector", "ERROR", name,
	"Properties.AdvancedEventSelectors",
	sprintf("advanced event selectors %v and %v have the same name and the same field selectors; PutEventSelectors rejects them with \"A duplicate list of event selectors was found\"", [i, j]),
	"Remove one of the two selectors. If they are meant to differ, give them different Name values or change a condition; the order of the field selectors does not make them different",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudtrail-trail-advancedeventselector.html") if {
	some name in resources_of_type("AWS::CloudTrail::Trail")
	sels := _pf_ctlib_aes(name)
	some i, a in sels
	some j, b in sels
	i < j
	_pf_ctdupsel_same_name(a, b)
	_pf_ctdupsel_set(a) == _pf_ctdupsel_set(b)
}
