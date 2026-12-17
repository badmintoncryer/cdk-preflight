package cdk_preflight

import rego.v1

# Type and body are validated independently by CFN: Policy is just a 1-20480
# character string in the schema, so nothing below this line is visible to any
# other layer. The two SecurityPolicy types disagree on BOTH the top-level JSON
# type and the accepted keys, and the server rejects each separately.

_pf_aoss_encshape_fix := "Give an encryption policy a JSON object {\"Rules\": [...], \"AWSOwnedKey\": true}; AllowFromPublic, SourceVPCEs and SourceServices belong to a Type: network policy"

violation contains make_diag_full("pf-aoss-security-policy-encryption-body-shape", "ERROR", name,
	"Properties.Policy",
	"the encryption policy document is not a JSON object; CreateSecurityPolicy answers \"Policy json is invalid, error: [$: array found, object expected]\"",
	_pf_aoss_encshape_fix, "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-opensearchserverless-securitypolicy.html") if {
	some name in _pf_aoss_enc
	d := _pf_aoss_doc(name)
	not is_object(d)
}

violation contains make_diag_full("pf-aoss-security-policy-encryption-body-shape", "ERROR", name,
	sprintf("Properties.Policy.%v", [k]),
	sprintf("%v is a network policy key but this policy has Type encryption; CreateSecurityPolicy answers \"Policy json is invalid, error: [$.%v: is not defined in the schema and the schema does not allow additional properties]\"", [k, k]),
	_pf_aoss_encshape_fix, "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-opensearchserverless-securitypolicy.html") if {
	some name in _pf_aoss_enc
	d := _pf_aoss_doc(name)
	is_object(d)
	some k in _pf_aoss_net_only_keys
	object.get(d, k, "__pf_absent") != "__pf_absent"
}

# Inside the object: Rules and, per rule, ResourceType and a non-empty Resource
# list are required (api and bench 2026-12-16, us-east-1). An empty Rules list
# is ACCEPTED for an encryption policy (unlike a retention policy), so it is
# not judged. These blocks read the document from a literal string only.

_pf_aoss_encshape_doc(name) := d if {
	raw := _pf_lit(name, "Properties.Policy")
	is_string(raw)
	json.is_valid(raw)
	d := json.unmarshal(raw)
	is_object(d)
}

_pf_aoss_encshape_rules(name) := [[sprintf("Properties.Policy.Rules[%v]", [i]), r] |
	rs := object.get(_pf_aoss_encshape_doc(name), "Rules", null)
	is_array(rs)
	some i, r in rs
	is_object(r)
]

_pf_aoss_encshape_url := "https://docs.aws.amazon.com/opensearch-service/latest/developerguide/serverless-encryption.html"

violation contains make_diag_full("pf-aoss-security-policy-encryption-body-shape", "ERROR", name,
	"Properties.Policy.Rules",
	"the encryption policy has no Rules; CreateSecurityPolicy answers \"Policy json is invalid, error: [$.Rules: is missing but it is required]\"",
	_pf_aoss_encshape_fix, _pf_aoss_encshape_url) if {
	some name in _pf_aoss_enc
	d := _pf_aoss_encshape_doc(name)
	object.get(d, "Rules", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-aoss-security-policy-encryption-body-shape", "ERROR", name,
	sprintf("%v.ResourceType", [p]),
	"the rule has no ResourceType; CreateSecurityPolicy answers \"Policy json is invalid, error: [$.Rules[0].ResourceType: is missing but it is required]\"",
	_pf_aoss_encshape_fix, _pf_aoss_encshape_url) if {
	some name in _pf_aoss_enc
	some [p, r] in _pf_aoss_encshape_rules(name)
	object.get(r, "ResourceType", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-aoss-security-policy-encryption-body-shape", "ERROR", name,
	sprintf("%v.Resource", [p]),
	"the rule has no Resource; CreateSecurityPolicy answers \"Policy json is invalid, error: [$.Rules[0].Resource: is missing but it is required]\"",
	_pf_aoss_encshape_fix, _pf_aoss_encshape_url) if {
	some name in _pf_aoss_enc
	some [p, r] in _pf_aoss_encshape_rules(name)
	object.get(r, "Resource", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-aoss-security-policy-encryption-body-shape", "ERROR", name,
	sprintf("%v.Resource", [p]),
	"the rule's Resource list is empty; CreateSecurityPolicy answers \"Policy json is invalid, error: [$.Rules[0].Resource: there must be a minimum of 1 items in the array]\"",
	_pf_aoss_encshape_fix, _pf_aoss_encshape_url) if {
	some name in _pf_aoss_enc
	some [p, r] in _pf_aoss_encshape_rules(name)
	r.Resource == []
}

violation contains make_diag_full("pf-aoss-security-policy-encryption-body-shape", "ERROR", name,
	sprintf("%v.Resource", [p]),
	sprintf("Resource is the string %v, not a list; CreateSecurityPolicy answers \"Policy json is invalid, error: [$.Rules[0].Resource: string found, array expected]\"", [r.Resource]),
	_pf_aoss_encshape_fix, _pf_aoss_encshape_url) if {
	some name in _pf_aoss_enc
	some [p, r] in _pf_aoss_encshape_rules(name)
	is_string(r.Resource)
}
