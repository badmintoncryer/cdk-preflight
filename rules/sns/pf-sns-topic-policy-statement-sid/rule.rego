package cdk_preflight

import rego.v1

# SNS rejects a topic policy whose statements do not all carry an ID ("Every policy
# statement must have a unique ID"). IAM policies make Sid optional, so a document
# written for IAM or S3 and reused here fails at deploy. The CDK L2 TopicPolicy
# assigns Sids itself; L1 and hand-written templates do not. Only a statement that is
# a literal object without a Sid key is judged, read from the raw document so that a
# statement under Fn::If (which may never be deployed) is left alone.
_pf_snssid_stmts(doc) := st if {
	st := doc.Statement
	is_array(st)
}

_pf_snssid_stmts(doc) := [st] if {
	st := doc.Statement
	is_object(st)
}

violation contains make_diag_full("pf-sns-topic-policy-statement-sid", "ERROR", name,
	sprintf("Properties.PolicyDocument.Statement.%d", [i]),
	"this topic policy statement has no Sid; SNS rejects a topic policy unless every statement has a unique ID",
	"Give every statement a Sid that is unique within the document",
	"https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-language-api-permissions-reference.html") if {
	some name in resources_of_type("AWS::SNS::TopicPolicy")
	doc := object.get(input.resources[name], ["properties", "PolicyDocument"], null)
	is_object(doc)
	not _pf_ll_marker(doc)
	some i, s in _pf_snssid_stmts(doc)
	is_object(s)
	not _pf_ll_marker(s)
	object.get(s, "Sid", "__pf_absent") == "__pf_absent"
}
