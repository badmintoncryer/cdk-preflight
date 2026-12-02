package cdk_preflight

import rego.v1

# A custom vocabulary needs its terms from Phrases or from VocabularyFileUri.

# The raw properties object, when it is a literal object (not an intrinsic marker).
_pf_trvn_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_trvn_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_trvn_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-transcribe-vocabulary-phrases-or-file", "ERROR", name,
	"Properties.Phrases",
	"the vocabulary sets neither Phrases nor VocabularyFileUri; a custom vocabulary needs one of them",
	"Add Phrases, or point VocabularyFileUri at the vocabulary file in S3",
	"https://docs.aws.amazon.com/transcribe/latest/APIReference/API_CreateVocabulary.html") if {
	some name in resources_of_type("AWS::Transcribe::Vocabulary")
	o := _pf_trvn_raw(name, [])
	_pf_trvn_absent(o, "Phrases")
	_pf_trvn_absent(o, "VocabularyFileUri")
}
