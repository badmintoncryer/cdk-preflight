package cdk_preflight

import rego.v1

# CreateMedicalVocabulary requires VocabularyFileUri (a medical vocabulary has no
# Phrases list); the registry schema does not mark it required.
violation contains make_diag_full("pf-transcribe-medical-vocabulary-file-required", "ERROR", name,
	"Properties.VocabularyFileUri",
	"the medical vocabulary has no VocabularyFileUri; CreateMedicalVocabulary requires the S3 location of the vocabulary file and answers \"Value at 'vocabularyFileUri' failed to satisfy constraint: Member must not be null\"",
	"Upload the vocabulary as a text file to S3 in the same Region and set VocabularyFileUri to s3://<bucket>/<key>. A medical vocabulary cannot list its terms inline: there is no Phrases property, unlike AWS::Transcribe::Vocabulary",
	"https://docs.aws.amazon.com/transcribe/latest/APIReference/API_CreateMedicalVocabulary.html") if {
	some name in resources_of_type("AWS::Transcribe::MedicalVocabulary")
	o := _pf_transcribelib_props(name)
	_pf_transcribelib_absent(o, "VocabularyFileUri")
}
