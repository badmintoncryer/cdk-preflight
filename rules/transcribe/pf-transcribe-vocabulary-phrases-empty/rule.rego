package cdk_preflight

import rego.v1

# CreateVocabulary takes Phrases with at least one entry; the registry schema
# sets no minimum, and the handler passes an empty list on (bench 2026-12-18).
violation contains make_diag_full("pf-transcribe-vocabulary-phrases-empty", "ERROR", name,
	"Properties.Phrases",
	"the vocabulary's Phrases list is empty; CreateVocabulary answers \"Value at 'phrases' failed to satisfy constraint: Member must have length greater than or equal to 1\"",
	"Put at least one phrase in Phrases, or remove Phrases and set VocabularyFileUri to a vocabulary file in S3. When the list comes from a condition, leave the whole vocabulary out instead of passing an empty list",
	"https://docs.aws.amazon.com/transcribe/latest/APIReference/API_CreateVocabulary.html") if {
	some name in resources_of_type("AWS::Transcribe::Vocabulary")
	o := _pf_transcribelib_props(name)
	ps := object.get(o, "Phrases", null)
	is_array(ps)
	count(ps) == 0
}
