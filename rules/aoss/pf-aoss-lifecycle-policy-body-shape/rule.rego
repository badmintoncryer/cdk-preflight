package cdk_preflight

import rego.v1

# A retention (lifecycle) policy is one JSON object {"Rules": [...]}; every
# rule needs ResourceType, a non-empty Resource list and exactly one of
# MinIndexRetention / NoMinIndexRetention. The CFN schema only knows Policy as
# a 1-20480 character string, so CreateLifecyclePolicy's own JSON schema is
# the first layer that reads the document. Each block quotes the answer it got
# (api and bench 2026-12-16, us-east-1). Lifecycle differs from encryption
# here: an encryption policy with "Rules": [] is accepted, a lifecycle policy
# is not, so these blocks stay on Type retention.
#
# The document is read only from a literal string (_pf_lit): a reference's
# logical id is not the document, and json.is_valid keeps a broken text to
# pf-aoss-policy-json-invalid.

_pf_aoss_lcshape_fix := "Write the policy as {\"Rules\": [{\"ResourceType\": \"index\", \"Resource\": [\"index/<collection>/<index>\"], \"MinIndexRetention\": \"30d\"}]} (or \"NoMinIndexRetention\": true instead of MinIndexRetention)"

_pf_aoss_lcshape_url := "https://docs.aws.amazon.com/opensearch-service/latest/developerguide/serverless-lifecycle.html"

_pf_aoss_lcshape_doc(name) := d if {
	raw := _pf_lit(name, "Properties.Policy")
	is_string(raw)
	json.is_valid(raw)
	d := json.unmarshal(raw)
}

_pf_aoss_lcshape_rules(name) := [[sprintf("Properties.Policy.Rules[%v]", [i]), r] |
	d := _pf_aoss_lcshape_doc(name)
	is_object(d)
	rs := object.get(d, "Rules", null)
	is_array(rs)
	some i, r in rs
	is_object(r)
]

violation contains make_diag_full("pf-aoss-lifecycle-policy-body-shape", "ERROR", name,
	"Properties.Policy",
	"the retention policy document is not a JSON object; CreateLifecyclePolicy answers \"Policy json is invalid, error: [$: array found, object expected]\"",
	_pf_aoss_lcshape_fix, _pf_aoss_lcshape_url) if {
	some name in _pf_aoss_life
	d := _pf_aoss_lcshape_doc(name)
	not is_object(d)
}

violation contains make_diag_full("pf-aoss-lifecycle-policy-body-shape", "ERROR", name,
	"Properties.Policy.Rules",
	"the retention policy has no Rules; CreateLifecyclePolicy answers \"Policy json is invalid, error: [$.Rules: is missing but it is required]\"",
	_pf_aoss_lcshape_fix, _pf_aoss_lcshape_url) if {
	some name in _pf_aoss_life
	d := _pf_aoss_lcshape_doc(name)
	is_object(d)
	object.get(d, "Rules", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-aoss-lifecycle-policy-body-shape", "ERROR", name,
	"Properties.Policy.Rules",
	"the retention policy's Rules list is empty; CreateLifecyclePolicy answers \"Policy json is invalid, error: [$.Rules: there must be a minimum of 1 items in the array]\"",
	_pf_aoss_lcshape_fix, _pf_aoss_lcshape_url) if {
	some name in _pf_aoss_life
	d := _pf_aoss_lcshape_doc(name)
	is_object(d)
	d.Rules == []
}

violation contains make_diag_full("pf-aoss-lifecycle-policy-body-shape", "ERROR", name,
	sprintf("%v.ResourceType", [p]),
	"the rule has no ResourceType; CreateLifecyclePolicy answers \"Policy json is invalid, error: [$.Rules[0].ResourceType: is missing but it is required]\"",
	_pf_aoss_lcshape_fix, _pf_aoss_lcshape_url) if {
	some name in _pf_aoss_life
	some [p, r] in _pf_aoss_lcshape_rules(name)
	object.get(r, "ResourceType", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-aoss-lifecycle-policy-body-shape", "ERROR", name,
	sprintf("%v.Resource", [p]),
	"the rule has no Resource; CreateLifecyclePolicy answers \"Policy json is invalid, error: [$.Rules[0].Resource: is missing but it is required]\"",
	_pf_aoss_lcshape_fix, _pf_aoss_lcshape_url) if {
	some name in _pf_aoss_life
	some [p, r] in _pf_aoss_lcshape_rules(name)
	object.get(r, "Resource", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-aoss-lifecycle-policy-body-shape", "ERROR", name,
	sprintf("%v.Resource", [p]),
	"the rule's Resource list is empty; CreateLifecyclePolicy answers \"Policy json is invalid, error: [$.Rules[0].Resource: there must be a minimum of 1 items in the array]\"",
	_pf_aoss_lcshape_fix, _pf_aoss_lcshape_url) if {
	some name in _pf_aoss_life
	some [p, r] in _pf_aoss_lcshape_rules(name)
	r.Resource == []
}

violation contains make_diag_full("pf-aoss-lifecycle-policy-body-shape", "ERROR", name,
	sprintf("%v.Resource", [p]),
	sprintf("Resource is the string %v, not a list; CreateLifecyclePolicy answers \"Policy json is invalid, error: [$.Rules[0].Resource: string found, array expected]\"", [r.Resource]),
	_pf_aoss_lcshape_fix, _pf_aoss_lcshape_url) if {
	some name in _pf_aoss_life
	some [p, r] in _pf_aoss_lcshape_rules(name)
	is_string(r.Resource)
}

violation contains make_diag_full("pf-aoss-lifecycle-policy-body-shape", "ERROR", name,
	sprintf("%v.MinIndexRetention", [p]),
	"the rule has neither MinIndexRetention nor NoMinIndexRetention; CreateLifecyclePolicy answers \"Policy json is invalid, error: [$.Rules[0].MinIndexRetention: is missing but it is required, $.Rules[0].NoMinIndexRetention: is missing but it is required]\"",
	_pf_aoss_lcshape_fix, _pf_aoss_lcshape_url) if {
	some name in _pf_aoss_life
	some [p, r] in _pf_aoss_lcshape_rules(name)
	object.get(r, "MinIndexRetention", "__pf_absent") == "__pf_absent"
	object.get(r, "NoMinIndexRetention", "__pf_absent") == "__pf_absent"
}
