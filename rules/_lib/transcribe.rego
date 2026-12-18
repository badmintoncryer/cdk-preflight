package cdk_preflight

import rego.v1

# Amazon Transcribe helpers. Never emits violations.

# The raw Properties object of a resource, when it is a literal object (not an intrinsic marker).
_pf_transcribelib_props(name) := o if {
	o := object.get(input.resources[name], "properties", null)
	is_object(o)
	not _pf_ll_marker(o)
}

# The key is written with a value that is not null and not an Fn::If marker.
_pf_transcribelib_present(o, k) if {
	is_object(o)
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

_pf_transcribelib_absent(o, k) if {
	is_object(o)
	object.get(o, k, "__pf_absent") == "__pf_absent"
}

_pf_transcribelib_filter_kinds := {"NonTalkTimeFilter", "InterruptionFilter", "TranscriptFilter", "SentimentFilter"}

# [index, kind, filter object] for every literal filter of a CallAnalyticsCategory's literal Rules list.
_pf_transcribelib_filters(name) := {[i, k, f] |
	props := _pf_transcribelib_props(name)
	rules := object.get(props, "Rules", null)
	is_array(rules)
	some i, r in rules
	is_object(r)
	not _pf_ll_marker(r)
	some k, f in r
	k in _pf_transcribelib_filter_kinds
	is_object(f)
	not _pf_ll_marker(f)
}

# The two time-range shapes and the keys of their start/end pair.
_pf_transcribelib_pair := {
	"AbsoluteTimeRange": ["StartTime", "EndTime"],
	"RelativeTimeRange": ["StartPercentage", "EndPercentage"],
}

# [range kind, range object] of a filter, when the range is a literal object.
_pf_transcribelib_ranges(f) := {[rk, r] |
	some rk, _ in _pf_transcribelib_pair
	r := object.get(f, rk, null)
	is_object(r)
	not _pf_ll_marker(r)
}
