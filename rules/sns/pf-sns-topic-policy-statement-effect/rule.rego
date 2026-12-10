package cdk_preflight

import rego.v1

# Every statement of an SNS topic policy needs Effect: SetTopicAttributes rejects a
# statement without one with "Invalid parameter: Policy Error: null" (measured
# 2026-12-09), a message that names neither the statement nor the key. Read from the raw
# document: the statement is a literal object (not an Fn::If) with no Effect key.
_pf_snseff_list(doc) := st if {
	st := doc.Statement
	is_array(st)
}

_pf_snseff_list(doc) := [st] if {
	st := doc.Statement
	is_object(st)
}

violation contains make_diag_full("pf-sns-topic-policy-statement-effect", "ERROR", name,
	"Properties.PolicyDocument.Statement",
	"a statement of this topic policy has no Effect; SetTopicAttributes fails with \"Invalid parameter: Policy Error: null\"",
	"Give every statement \"Effect\": \"Allow\" or \"Deny\"",
	"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_effect.html") if {
	some name in resources_of_type("AWS::SNS::TopicPolicy")
	doc := object.get(input.resources[name], ["properties", "PolicyDocument"], null)
	is_object(doc)
	not _pf_ll_marker(doc)
	some s in _pf_snseff_list(doc)
	is_object(s)
	not _pf_ll_marker(s)
	object.get(s, "Effect", "__pf_absent") == "__pf_absent"
}
