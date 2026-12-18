package cdk_preflight

import rego.v1

# Words and VocabularyFilterFileUri are alternatives; CreateVocabularyFilter
# refuses a request with both, with the same sentence as for neither.
violation contains make_diag_full("pf-transcribe-vocabulary-filter-words-file-exclusive", "ERROR", name,
	"Properties.VocabularyFilterFileUri",
	"the vocabulary filter sets both Words and VocabularyFilterFileUri; CreateVocabularyFilter takes one source and answers \"You need to provide either the Words field or the VocabularyFilterFileUri field\"",
	"Keep either Words or VocabularyFilterFileUri. To combine both lists, append the Words to the file and drop Words",
	"https://docs.aws.amazon.com/transcribe/latest/APIReference/API_CreateVocabularyFilter.html") if {
	some name in resources_of_type("AWS::Transcribe::VocabularyFilter")
	o := _pf_transcribelib_props(name)
	_pf_transcribelib_present(o, "Words")
	_pf_transcribelib_present(o, "VocabularyFilterFileUri")
}
