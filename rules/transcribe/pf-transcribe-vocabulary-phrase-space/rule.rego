package cdk_preflight

import rego.v1

# Phrases are single tokens: words of a multi-word phrase are joined with
# hyphens. A phrase with a space is accepted by CreateVocabulary, and the
# vocabulary then fails to build ("unsupported characters (\" \")"); the
# CloudFormation handler waits for READY and fails the resource as
# NotStabilized (api and bench 2026-12-18, us-east-1).
violation contains make_diag_full("pf-transcribe-vocabulary-phrase-space", "ERROR", name,
	sprintf("Properties.Phrases[%d]", [i]),
	sprintf("the phrase \"%v\" contains a space; the vocabulary fails to build (\"Your custom vocabulary file contains one or more unsupported characters (\" \")\") and CloudFormation reports \"failed to build. VocabularyState=FAILED\"", [p]),
	"Join the words of a phrase with hyphens (Los-Angeles, not Los Angeles). To control how the phrase is written in the transcript, use a table-format vocabulary file in VocabularyFileUri with a DisplayAs column instead of Phrases",
	"https://docs.aws.amazon.com/transcribe/latest/dg/custom-vocabulary-create-list.html") if {
	some name in resources_of_type("AWS::Transcribe::Vocabulary")
	o := _pf_transcribelib_props(name)
	ps := object.get(o, "Phrases", null)
	is_array(ps)
	some i, p in ps
	is_string(p)
	contains(p, " ")
}
