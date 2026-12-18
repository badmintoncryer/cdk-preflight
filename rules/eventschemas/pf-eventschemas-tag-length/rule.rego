package cdk_preflight

import rego.v1

# The registry schemas type the tag Key and Value as bare strings; the API
# checks the tag map (key 1-128, value 0-256). Measured 2026-12-18, us-east-1,
# AWS::EventSchemas::Registry: a 129-character key gives "Map keys must
# satisfy constraint: [Member must have length less than or equal to 128" and a
# 257-character value "Map value must satisfy constraint: [Member must have
# length less than or equal to 256". The same Tags shape is sent by Schema and
# Discoverer.
_pf_schtag_types := {"AWS::EventSchemas::Registry", "AWS::EventSchemas::Schema", "AWS::EventSchemas::Discoverer"}

_pf_schtag_url := "https://docs.aws.amazon.com/eventbridge/latest/schema-reference/"

_pf_schtag_field(name, field) := {[t.index, v] |
	some t in flatten_list(name, "Properties.Tags")
	is_object(t.value)
	v := t.value[field]
	_pf_is_lit(v)
	is_string(v)
}

violation contains make_diag_full("pf-eventschemas-tag-length", "ERROR", name,
	sprintf("Properties.Tags.%d.Key", [idx]),
	sprintf("Tag key is %d characters; the EventBridge Schemas API fails with \"Map keys must satisfy constraint: [Member must have length less than or equal to 128\"", [count(k)]),
	"Shorten the tag key to 128 characters or fewer",
	_pf_schtag_url) if {
	some ty in _pf_schtag_types
	some name in resources_of_type(ty)
	some [idx, k] in _pf_schtag_field(name, "Key")
	count(k) > 128
}

violation contains make_diag_full("pf-eventschemas-tag-length", "ERROR", name,
	sprintf("Properties.Tags.%d.Value", [idx]),
	sprintf("Tag value is %d characters; the EventBridge Schemas API fails with \"Map value must satisfy constraint: [Member must have length less than or equal to 256\"", [count(v)]),
	"Shorten the tag value to 256 characters or fewer",
	_pf_schtag_url) if {
	some ty in _pf_schtag_types
	some name in resources_of_type(ty)
	some [idx, v] in _pf_schtag_field(name, "Value")
	count(v) > 256
}
