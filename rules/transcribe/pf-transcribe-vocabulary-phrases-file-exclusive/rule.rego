package cdk_preflight

import rego.v1

# "You cannot use this parameter together with Phrases" (VocabularyFileUri).

# The raw properties object, when it is a literal object (not an intrinsic marker).
_pf_trvx_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_trvx_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_trvx_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-transcribe-vocabulary-phrases-file-exclusive", "ERROR", name,
	"Properties.VocabularyFileUri",
	"the vocabulary sets both Phrases and VocabularyFileUri; Transcribe takes one source for a custom vocabulary",
	"Keep either Phrases or VocabularyFileUri",
	"https://docs.aws.amazon.com/transcribe/latest/APIReference/API_CreateVocabulary.html") if {
	some name in resources_of_type("AWS::Transcribe::Vocabulary")
	o := _pf_trvx_raw(name, [])
	_pf_trvx_present(o, "Phrases")
	_pf_trvx_present(o, "VocabularyFileUri")
}
