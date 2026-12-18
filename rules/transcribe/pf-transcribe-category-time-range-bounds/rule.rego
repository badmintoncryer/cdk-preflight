package cdk_preflight

import rego.v1

# The start/end pair of a time range (StartTime/EndTime, StartPercentage/EndPercentage)
# needs both ends and a start strictly below the end. CreateCallAnalyticsCategory
# answers "The time range you specified is invalid" for an equal pair, a reversed
# pair and a pair with one end (api and bench 2026-12-18, us-east-1: 999/1000 and
# 49/50 are accepted, 1000/1000, 50/50, 1000/999 and 51/50 are not).

_pf_trctrb_fix := "Set both ends of the pair with the start strictly below the end (StartTime < EndTime in milliseconds, StartPercentage < EndPercentage in percent). For a window at the start or end of the call, use First or Last alone instead of the pair"

_pf_trctrb_url := "https://docs.aws.amazon.com/transcribe/latest/APIReference/API_AbsoluteTimeRange.html"

violation contains make_diag_full("pf-transcribe-category-time-range-bounds", "ERROR", name,
	sprintf("Properties.Rules[%d].%s.%s.%s", [i, k, rk, e]),
	sprintf("the %s of rule %d runs from %v to %v; the start must be below the end and CreateCallAnalyticsCategory answers \"The time range you specified is invalid\"", [rk, i, sv, ev]),
	_pf_trctrb_fix, _pf_trctrb_url) if {
	some name in resources_of_type("AWS::Transcribe::CallAnalyticsCategory")
	some [i, k, f] in _pf_transcribelib_filters(name)
	some [rk, r] in _pf_transcribelib_ranges(f)
	[s, e] := _pf_transcribelib_pair[rk]
	sv := _pf_onum(r, s)
	ev := _pf_onum(r, e)
	sv >= ev
}

violation contains make_diag_full("pf-transcribe-category-time-range-bounds", "ERROR", name,
	sprintf("Properties.Rules[%d].%s.%s", [i, k, rk]),
	sprintf("the %s of rule %d sets %s without %s; the pair needs both ends and CreateCallAnalyticsCategory answers \"The time range you specified is invalid\"", [rk, i, have, miss]),
	_pf_trctrb_fix, _pf_trctrb_url) if {
	some name in resources_of_type("AWS::Transcribe::CallAnalyticsCategory")
	some [i, k, f] in _pf_transcribelib_filters(name)
	some [rk, r] in _pf_transcribelib_ranges(f)
	[s, e] := _pf_transcribelib_pair[rk]
	some [have, miss] in [[s, e], [e, s]]
	_pf_transcribelib_present(r, have)
	_pf_transcribelib_absent(r, miss)
	_pf_transcribelib_absent(r, "First")
	_pf_transcribelib_absent(r, "Last")
}
