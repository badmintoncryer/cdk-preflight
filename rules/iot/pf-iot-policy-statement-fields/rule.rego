package cdk_preflight

import rego.v1

_pf_iotpolfld_msg := {
	"Effect": "Effect must be explicitly available for a statement",
	"Action": "Missing required field Action",
	"Resource": "Missing required field Resource",
}

# A statement that names a field through NotAction / NotResource is a different
# shape; only Effect has no Not- form.
_pf_iotpolfld_present(s, "Effect") if _pf_iotpolfld_has(s, "Effect")

_pf_iotpolfld_present(s, "Action") if _pf_iotpolfld_has(s, "Action")

_pf_iotpolfld_present(s, "Action") if _pf_iotpolfld_has(s, "NotAction")

_pf_iotpolfld_present(s, "Resource") if _pf_iotpolfld_has(s, "Resource")

_pf_iotpolfld_present(s, "Resource") if _pf_iotpolfld_has(s, "NotResource")

_pf_iotpolfld_has(s, k) if object.get(s, k, "__pf_absent") != "__pf_absent"

violation contains make_diag_full("pf-iot-policy-statement-fields", "ERROR", name,
	sprintf("%s.Statement.%d", [path, i]),
	sprintf("statement %d has no %s; the stack event reads \"Policy document is Malformed: %s\"", [i, k, _pf_iotpolfld_msg[k]]),
	"Give every statement an Effect, an Action (or NotAction) and a Resource (or NotResource)",
	"https://docs.aws.amazon.com/iot/latest/developerguide/iot-policies.html") if {
	some [name, path, d] in _pf_iotlib_policy_docs
	some [i, s] in _pf_iamlib_stmts(d)
	is_object(s)
	not _pf_iotlib_opaque_doc(s)
	some k in ["Effect", "Action", "Resource"]
	not _pf_iotpolfld_present(s, k)
}
