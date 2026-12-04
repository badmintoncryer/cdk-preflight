package cdk_preflight

import rego.v1

# SNS rejects a topic policy whose statements do not have unique IDs ("Every policy
# statement must have a unique ID"). A statement without a Sid counts as the empty ID,
# so one statement may omit it (measured: deploys) but two may not. IAM makes Sid
# optional, so a document written for IAM or S3 and reused here fails at deploy; the
# CDK L2 TopicPolicy assigns Sids itself. Read from the raw document: the statement
# list must be a literal array with no Fn::If element, and every Sid literal or absent.
_pf_snssid_sid(s) := "" if object.get(s, "Sid", "__pf_absent") == "__pf_absent"

_pf_snssid_sid(s) := v if {
	v := object.get(s, "Sid", null)
	is_string(v)
}

_pf_snssid_sids(doc) := sids if {
	st := doc.Statement
	is_array(st)
	every s in st {
		is_object(s)
		not _pf_ll_marker(s)
	}
	sids := [x | some s in st; x := _pf_snssid_sid(s)]
	count(sids) == count(st)
}

violation contains make_diag_full("pf-sns-topic-policy-statement-sid-unique", "ERROR", name,
	"Properties.PolicyDocument.Statement",
	msg,
	"Give every statement its own Sid",
	"https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-language-api-permissions-reference.html") if {
	some name in resources_of_type("AWS::SNS::TopicPolicy")
	doc := object.get(input.resources[name], ["properties", "PolicyDocument"], null)
	is_object(doc)
	not _pf_ll_marker(doc)
	sids := _pf_snssid_sids(doc)
	some sid in {x | some x in sids}
	count([1 | some y in sids; y == sid]) > 1
	msg := _pf_snssid_msg(sid)
}

_pf_snssid_msg(sid) := "two or more statements of this topic policy have no Sid; SNS rejects a topic policy unless every statement has a unique ID" if sid == ""

_pf_snssid_msg(sid) := sprintf("two or more statements of this topic policy share the Sid '%s'; SNS rejects a topic policy unless every statement has a unique ID", [sid]) if sid != ""
