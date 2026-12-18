package cdk_preflight

import rego.v1

# A filter's time range is one of: a start/end pair, First, or Last, given
# either as an AbsoluteTimeRange or as a RelativeTimeRange. CreateCallAnalyticsCategory
# answers "You cannot have multiple time ranges in your request" when a filter
# sets both range kinds, or a range sets two of the three forms (api and bench
# 2026-12-18, us-east-1). An empty range object gets the same answer from the
# API; it is not claimed here because no deploy measured it.

_pf_trctrs_fix := "Give each filter one time range: either AbsoluteTimeRange (milliseconds) or RelativeTimeRange (percent of the call), and inside it either the StartTime/EndTime (StartPercentage/EndPercentage) pair, or First, or Last alone. To match two windows, add a second rule with the same filter"

_pf_trctrs_url := "https://docs.aws.amazon.com/transcribe/latest/APIReference/API_AbsoluteTimeRange.html"

# How many of the three forms a range sets.
_pf_trctrs_forms(rk, r) := n if {
	[s, e] := _pf_transcribelib_pair[rk]
	pair := count([1 | some k in [s, e]; _pf_transcribelib_present(r, k)]) > 0
	n := count([1 | pair]) + count([1 | some k in ["First", "Last"]; _pf_transcribelib_present(r, k)])
}

violation contains make_diag_full("pf-transcribe-category-time-range-single", "ERROR", name,
	sprintf("Properties.Rules[%d].%s.RelativeTimeRange", [i, k]),
	sprintf("the %s of rule %d sets both AbsoluteTimeRange and RelativeTimeRange; CreateCallAnalyticsCategory answers \"You cannot have multiple time ranges in your request\"", [k, i]),
	_pf_trctrs_fix, _pf_trctrs_url) if {
	some name in resources_of_type("AWS::Transcribe::CallAnalyticsCategory")
	some [i, k, f] in _pf_transcribelib_filters(name)
	_pf_transcribelib_present(f, "AbsoluteTimeRange")
	_pf_transcribelib_present(f, "RelativeTimeRange")
}

violation contains make_diag_full("pf-transcribe-category-time-range-single", "ERROR", name,
	sprintf("Properties.Rules[%d].%s.%s", [i, k, rk]),
	sprintf("the %s of rule %d sets %d of the three %s forms (the start/end pair, First, Last); CreateCallAnalyticsCategory answers \"You cannot have multiple time ranges in your request\"", [rk, i, n, rk]),
	_pf_trctrs_fix, _pf_trctrs_url) if {
	some name in resources_of_type("AWS::Transcribe::CallAnalyticsCategory")
	some [i, k, f] in _pf_transcribelib_filters(name)
	some [rk, r] in _pf_transcribelib_ranges(f)
	n := _pf_trctrs_forms(rk, r)
	n > 1
}
