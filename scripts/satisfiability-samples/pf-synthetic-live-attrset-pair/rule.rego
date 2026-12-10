package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: two attribute values under different keys
# can differ (witness element variables must not be shared).
_pf_syn_attrset(name, key) := {v |
	some it in flatten_list(name, "Properties.Tags")
	object.get(it.value, "Key", null) == key
	v := object.get(it.value, "Value", null)
}

_pf_syn_attr(name, key) := v if {
	s := _pf_syn_attrset(name, key)
	count(s) == 1
	some v in s
}

violation contains make_diag_full("pf-synthetic-live-attrset-pair", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	d := _pf_syn_attr(name, "a")
	u := _pf_syn_attr(name, "b")
	d != u
}
