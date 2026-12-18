package cdk_preflight

import rego.v1

# Vocabulary, vocabulary filter, medical vocabulary and Call Analytics category
# names are unique per account and Region, per resource type. Two resources of
# one type whose name is the same literal, or the same expression (the same
# Fn::Sub text, which yields the same value in one stack), collide: the handler
# answers AlreadyExists for the second one, or CloudFormation reports the clash
# itself when the two creates race (bench 2026-12-18, us-east-1).

_pf_trdup_fix := "Give each resource its own name, for example by appending a suffix to the shared expression (${AWS::StackName}-a, ${AWS::StackName}-b). Names are unique per account and Region, so the same name in another stack of the same account fails the same way"

_pf_trdup_url := "https://docs.aws.amazon.com/transcribe/latest/APIReference/API_CreateVocabulary.html"

_pf_trdup_name(name, prop) := v if {
	o := _pf_transcribelib_props(name)
	v := object.get(o, prop, null)
	v != null
	not _pf_ll_conditional(v)
}

# [a, b] with a < b by logical id.
_pf_trdup_pairs(t, prop) := {[a, b] |
	some a in resources_of_type(t)
	some b in resources_of_type(t)
	a < b
	_pf_trdup_name(a, prop) == _pf_trdup_name(b, prop)
}

violation contains make_diag_full("pf-transcribe-name-duplicate", "ERROR", b,
	"Properties.VocabularyName",
	sprintf("%s and %s are both AWS::Transcribe::Vocabulary with the same VocabularyName; the name is unique per account and Region, so the second create fails with AlreadyExists (\"Resource \\\"<name>\\\" already exists\")", [a, b]),
	_pf_trdup_fix, _pf_trdup_url) if {
	some [a, b] in _pf_trdup_pairs("AWS::Transcribe::Vocabulary", "VocabularyName")
}
violation contains make_diag_full("pf-transcribe-name-duplicate", "ERROR", b,
	"Properties.VocabularyFilterName",
	sprintf("%s and %s are both AWS::Transcribe::VocabularyFilter with the same VocabularyFilterName; the name is unique per account and Region, so the second create fails with AlreadyExists (\"Resource \\\"<name>\\\" already exists\")", [a, b]),
	_pf_trdup_fix, _pf_trdup_url) if {
	some [a, b] in _pf_trdup_pairs("AWS::Transcribe::VocabularyFilter", "VocabularyFilterName")
}
violation contains make_diag_full("pf-transcribe-name-duplicate", "ERROR", b,
	"Properties.VocabularyName",
	sprintf("%s and %s are both AWS::Transcribe::MedicalVocabulary with the same VocabularyName; the name is unique per account and Region, so the second create fails with AlreadyExists (\"Resource \\\"<name>\\\" already exists\")", [a, b]),
	_pf_trdup_fix, _pf_trdup_url) if {
	some [a, b] in _pf_trdup_pairs("AWS::Transcribe::MedicalVocabulary", "VocabularyName")
}
violation contains make_diag_full("pf-transcribe-name-duplicate", "ERROR", b,
	"Properties.CategoryName",
	sprintf("%s and %s are both AWS::Transcribe::CallAnalyticsCategory with the same CategoryName; the name is unique per account and Region, so the second create fails with AlreadyExists (\"Resource \\\"<name>\\\" already exists\")", [a, b]),
	_pf_trdup_fix, _pf_trdup_url) if {
	some [a, b] in _pf_trdup_pairs("AWS::Transcribe::CallAnalyticsCategory", "CategoryName")
}
