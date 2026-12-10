package cdk_preflight

import rego.v1

_pf_ecrlpa_url := "https://docs.aws.amazon.com/AmazonECR/latest/userguide/lifecycle_policy_parameters.html"

_pf_ecrlpa_fix := "Use action {\"type\":\"expire\"}, or {\"type\":\"transition\",\"targetStorageClass\":\"archive\"}"

violation contains make_diag_full("pf-ecr-lifecycle-action", "ERROR", name,
	sprintf("%s[%d].action.type", [_pf_ecrlib_prop(name), i]),
	sprintf("action type is '%s'; PutLifecyclePolicy accepts expire or transition", [ty]),
	_pf_ecrlpa_fix, _pf_ecrlpa_url) if {
	some [name, i, rule] in _pf_ecrlib_rules
	ty := object.get(_pf_ecrlib_action(rule), "type", null)
	is_string(ty)
	not ty in {"expire", "transition"}
}

violation contains make_diag_full("pf-ecr-lifecycle-action", "ERROR", name,
	sprintf("%s[%d].action", [_pf_ecrlib_prop(name), i]),
	sprintf("rule %d transitions images but does not set targetStorageClass; PutLifecyclePolicy fails with \"Could not map policyString into LifecyclePolicy\"", [i]),
	_pf_ecrlpa_fix, _pf_ecrlpa_url) if {
	some [name, i, rule] in _pf_ecrlib_rules
	act := _pf_ecrlib_action(rule)
	object.get(act, "type", null) == "transition"
	_pf_ecrlib_absent(act, "targetStorageClass")
}

violation contains make_diag_full("pf-ecr-lifecycle-action", "ERROR", name,
	sprintf("%s[%d].action.targetStorageClass", [_pf_ecrlib_prop(name), i]),
	sprintf("targetStorageClass is '%s'; archive is the only value a transition action accepts", [tsc]),
	_pf_ecrlpa_fix, _pf_ecrlpa_url) if {
	some [name, i, rule] in _pf_ecrlib_rules
	tsc := object.get(_pf_ecrlib_action(rule), "targetStorageClass", null)
	is_string(tsc)
	tsc != "archive"
}

# targetStorageClass belongs to the transition action only: an expire action that names one is rejected
# ("instance failed to match exactly one schema (matched 0 out of 2)", 2026-12-10 us-east-1 API).
violation contains make_diag_full("pf-ecr-lifecycle-action", "ERROR", name,
	sprintf("%s[%d].action.targetStorageClass", [_pf_ecrlib_prop(name), i]),
	sprintf("rule %d expires images but also sets targetStorageClass; PutLifecyclePolicy accepts targetStorageClass only on a transition action", [i]),
	_pf_ecrlpa_fix, _pf_ecrlpa_url) if {
	some [name, i, rule] in _pf_ecrlib_rules
	act := _pf_ecrlib_action(rule)
	object.get(act, "type", null) == "expire"
	_pf_ecrlib_get(act, "targetStorageClass")
}

# Archived images can only expire: a transition action on a sinceImageTransitioned rule is rejected
# ("SINCE_IMAGE_TRANSITIONED CountType can only be used with EXPIRE ActionType", 2026-12-10 us-east-1 API).
violation contains make_diag_full("pf-ecr-lifecycle-action", "ERROR", name,
	sprintf("%s[%d].action.type", [_pf_ecrlib_prop(name), i]),
	sprintf("rule %d transitions images selected by sinceImageTransitioned; archived images can only expire (\"SINCE_IMAGE_TRANSITIONED CountType can only be used with EXPIRE ActionType\")", [i]),
	_pf_ecrlpa_fix, _pf_ecrlpa_url) if {
	some [name, i, rule] in _pf_ecrlib_rules
	object.get(_pf_ecrlib_action(rule), "type", null) == "transition"
	object.get(_pf_ecrlib_selection(rule), "countType", null) == "sinceImageTransitioned"
}
