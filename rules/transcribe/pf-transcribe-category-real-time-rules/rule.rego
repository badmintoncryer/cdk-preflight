package cdk_preflight

import rego.v1

# Real-time Call Analytics categories match on transcript text only. With
# InputType REAL_TIME, CreateCallAnalyticsCategory answers "The category rule
# you specified is not supported" for any other filter, for a TranscriptFilter
# with a time range, and for a TranscriptFilter with Negate true (api and bench
# 2026-12-18, us-east-1). ParticipantRole and Negate false are accepted.

_pf_trcrt_fix := "For a REAL_TIME category use only TranscriptFilter rules, without AbsoluteTimeRange / RelativeTimeRange and without Negate: true. Sentiment, interruption and non-talk-time rules (and time ranges, and negation) work only in POST_CALL categories, so put them in a second category with InputType POST_CALL"

_pf_trcrt_url := "https://docs.aws.amazon.com/transcribe/latest/dg/tca-categories-stream.html"

_pf_trcrt_real_time(name) if _pf_lit(name, "Properties.InputType") == "REAL_TIME"

violation contains make_diag_full("pf-transcribe-category-real-time-rules", "ERROR", name,
	sprintf("Properties.Rules[%d].%s", [i, k]),
	sprintf("rule %d of the REAL_TIME category is a %s; real-time categories take only TranscriptFilter and CreateCallAnalyticsCategory answers \"The category rule you specified is not supported\"", [i, k]),
	_pf_trcrt_fix, _pf_trcrt_url) if {
	some name in resources_of_type("AWS::Transcribe::CallAnalyticsCategory")
	_pf_trcrt_real_time(name)
	some [i, k, _] in _pf_transcribelib_filters(name)
	k != "TranscriptFilter"
}

violation contains make_diag_full("pf-transcribe-category-real-time-rules", "ERROR", name,
	sprintf("Properties.Rules[%d].TranscriptFilter.%s", [i, rk]),
	sprintf("the TranscriptFilter of rule %d of the REAL_TIME category sets %s; real-time categories take no time range and CreateCallAnalyticsCategory answers \"The category rule you specified is not supported\"", [i, rk]),
	_pf_trcrt_fix, _pf_trcrt_url) if {
	some name in resources_of_type("AWS::Transcribe::CallAnalyticsCategory")
	_pf_trcrt_real_time(name)
	some [i, k, f] in _pf_transcribelib_filters(name)
	k == "TranscriptFilter"
	some rk in ["AbsoluteTimeRange", "RelativeTimeRange"]
	_pf_transcribelib_present(f, rk)
}

violation contains make_diag_full("pf-transcribe-category-real-time-rules", "ERROR", name,
	sprintf("Properties.Rules[%d].TranscriptFilter.Negate", [i]),
	sprintf("the TranscriptFilter of rule %d of the REAL_TIME category sets Negate to true; real-time categories cannot negate a match and CreateCallAnalyticsCategory answers \"The category rule you specified is not supported\"", [i]),
	_pf_trcrt_fix, _pf_trcrt_url) if {
	some name in resources_of_type("AWS::Transcribe::CallAnalyticsCategory")
	_pf_trcrt_real_time(name)
	some [i, k, f] in _pf_transcribelib_filters(name)
	k == "TranscriptFilter"
	object.get(f, "Negate", null) in {true, "true"}
}
