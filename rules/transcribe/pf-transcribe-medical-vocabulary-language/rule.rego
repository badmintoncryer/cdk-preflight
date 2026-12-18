package cdk_preflight

import rego.v1

# Amazon Transcribe Medical is US English only. The registry schema lists 39
# language codes for MedicalVocabulary.LanguageCode, so neither the schema nor
# the engine stops the others; CreateMedicalVocabulary does.
violation contains make_diag_full("pf-transcribe-medical-vocabulary-language", "ERROR", name,
	"Properties.LanguageCode",
	sprintf("the medical vocabulary's LanguageCode is %v; Amazon Transcribe Medical takes only en-US and CreateMedicalVocabulary answers \"Medical Custom Vocabulary is not supported for language %v\"", [lc, lc]),
	"Set LanguageCode to en-US. Medical vocabularies exist only for US English; for terms in another language use AWS::Transcribe::Vocabulary, which takes the language codes of standard transcription",
	"https://docs.aws.amazon.com/transcribe/latest/APIReference/API_CreateMedicalVocabulary.html") if {
	some name in resources_of_type("AWS::Transcribe::MedicalVocabulary")
	lc := _pf_lit(name, "Properties.LanguageCode")
	is_string(lc)
	lc != "en-US"
}
