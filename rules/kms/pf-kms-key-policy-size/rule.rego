package cdk_preflight

import rego.v1

_pf_kmssize_url := "https://docs.aws.amazon.com/kms/latest/developerguide/resource-limits.html"

# KeyPolicy arrives as a JSON object or as a JSON string (both are valid CloudFormation).
_pf_kmssize_doc(name) := doc if {
	doc := resolve(name, "Properties.KeyPolicy")
	is_object(doc)
	not _pf_marker(doc)
}

_pf_kmssize_doc(name) := doc if {
	raw := _pf_lit(name, "Properties.KeyPolicy")
	is_string(raw)
	json.is_valid(raw)
	doc := json.unmarshal(raw)
	is_object(doc)
}

# KMS counts a normalized document, not the bytes it was sent (measured 2026-12-09 us-east-1
# by CreateKey, whose LimitExceededException reports the count): whitespace is dropped, an
# account root principal (arn:<partition>:iam::<account>:root) is counted as the bare account
# id, a one-element list as its element, and a missing Version as present. The compact
# serialization minus those savings is a lower bound of that count; every array is given the
# two-character saving, so the rule stays quiet when in doubt.
_pf_kmssize_min(doc) := n if {
	s := json.marshal(doc)
	roots := regex.find_n(`"arn:[a-z-]+:iam::[0-9]{12}:root"`, s, -1)
	root_saving := sum([x | some r in roots; x := count(r) - 14])
	n := (_pf_json_size_min(doc) - root_saving) - (2 * strings.count(s, "["))
}

violation contains make_diag_full("pf-kms-key-policy-size", "ERROR", name,
	"Properties.KeyPolicy",
	sprintf("The key policy is at least %d characters as KMS counts them; CreateKey fails with \"Keys support only policies up to 32768 characters long\"", [n]),
	"Shorten the key policy: merge statements, drop Sid strings and long conditions, or grant through IAM policies (the root statement delegates to IAM)",
	_pf_kmssize_url) if {
	some name in resources_of_type("AWS::KMS::Key")
	doc := _pf_kmssize_doc(name)
	n := _pf_kmssize_min(doc)
	n > 32768
}
