package cdk_preflight

import rego.v1

# A vocabulary filter takes its words from Words or from VocabularyFilterFileUri;
# with neither, CreateVocabularyFilter refuses it.
violation contains make_diag_full("pf-transcribe-vocabulary-filter-words-or-file", "ERROR", name,
	"Properties.Words",
	"the vocabulary filter sets neither Words nor VocabularyFilterFileUri; CreateVocabularyFilter answers \"You need to provide either the Words field or the VocabularyFilterFileUri field\"",
	"Add Words (the terms to filter, up to 256 characters each), or point VocabularyFilterFileUri at a text file in S3 with one term per line",
	"https://docs.aws.amazon.com/transcribe/latest/APIReference/API_CreateVocabularyFilter.html") if {
	some name in resources_of_type("AWS::Transcribe::VocabularyFilter")
	o := _pf_transcribelib_props(name)
	_pf_transcribelib_absent(o, "Words")
	_pf_transcribelib_absent(o, "VocabularyFilterFileUri")
}
