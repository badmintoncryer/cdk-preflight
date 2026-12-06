package cdk_preflight

import rego.v1

_pf_ecrlpr_url := "https://docs.aws.amazon.com/AmazonECR/latest/userguide/lifecycle_policy_parameters.html"

_pf_ecrlpr_fix := "Give every rule a distinct rulePriority >= 1 and let the tagStatus=any rule (at most one) have the highest number"

_pf_ecrlpr_prio(rule) := p if {
	p := object.get(rule, "rulePriority", null)
	is_number(p)
}

# PutLifecyclePolicy orders and counts the tagStatus=any rules per storage class: an any rule on standard
# images and one on archived images (sinceImageTransitioned) live side by side, at any priorities
# (2026-12-06 ap-northeast-1, PutLifecyclePolicy accepted both orders; "Rule for tagStatus=ANY must have the
# lowest priority per storage class.", "Only one rule can specify 'ANY' tags per storage class.").
_pf_ecrlpr_class(rule) := _pf_default("pf-ecr-lifecycle-rule-priority", "storageClass") if _pf_ecrlib_absent(_pf_ecrlib_selection(rule), "storageClass")

_pf_ecrlpr_class(rule) := lower(c) if {
	c := _pf_oval(_pf_ecrlib_selection(rule), "storageClass")
	is_string(c)
}

_pf_ecrlpr_any(name, c) := [i | some [n, i, rule] in _pf_ecrlib_rules; n == name; _pf_oval(_pf_ecrlib_selection(rule), "tagStatus") == "any"; _pf_ecrlpr_class(rule) == c]

violation contains make_diag_full("pf-ecr-lifecycle-rule-priority", "ERROR", name,
	sprintf("%s[%d].rulePriority", [_pf_ecrlib_prop(name), i]),
	sprintf("rulePriority %d is used by more than one rule; PutLifecyclePolicy fails with \"Duplicate priority in multiple rules\"", [p]),
	_pf_ecrlpr_fix, _pf_ecrlpr_url) if {
	some [name, i, rule] in _pf_ecrlib_rules
	p := _pf_ecrlpr_prio(rule)
	some [n2, j, other] in _pf_ecrlib_rules
	n2 == name
	j != i
	_pf_ecrlpr_prio(other) == p
}

violation contains make_diag_full("pf-ecr-lifecycle-rule-priority", "ERROR", name,
	sprintf("%s[%d].rulePriority", [_pf_ecrlib_prop(name), i]),
	sprintf("rulePriority is %d; PutLifecyclePolicy accepts positive integers only (\"numeric instance is lower than the required minimum\")", [p]),
	_pf_ecrlpr_fix, _pf_ecrlpr_url) if {
	some [name, i, rule] in _pf_ecrlib_rules
	p := _pf_ecrlpr_prio(rule)
	p < 1
}

violation contains make_diag_full("pf-ecr-lifecycle-rule-priority", "ERROR", name,
	sprintf("%s[%d].selection.tagStatus", [_pf_ecrlib_prop(name), i]),
	sprintf("the tagStatus=any rule has rulePriority %d but another rule of the same storage class has %d; PutLifecyclePolicy fails with \"Rule for tagStatus=ANY must have the lowest priority per storage class.\"", [p, q]),
	_pf_ecrlpr_fix, _pf_ecrlpr_url) if {
	some [name, i, rule] in _pf_ecrlib_rules
	_pf_oval(_pf_ecrlib_selection(rule), "tagStatus") == "any"
	p := _pf_ecrlpr_prio(rule)
	some [n2, j, other] in _pf_ecrlib_rules
	n2 == name
	j != i
	q := _pf_ecrlpr_prio(other)
	q > p
	_pf_ecrlpr_class(other) == _pf_ecrlpr_class(rule)
}

violation contains make_diag_full("pf-ecr-lifecycle-rule-priority", "ERROR", name,
	_pf_ecrlib_prop(name),
	sprintf("%d rules of the %s storage class use tagStatus=any; PutLifecyclePolicy fails with \"Only one rule can specify 'ANY' tags per storage class.\"", [count(anys), c]),
	_pf_ecrlpr_fix, _pf_ecrlpr_url) if {
	some name, _ in input.resources
	some c in {c | some [n, _, rule] in _pf_ecrlib_rules; n == name; c := _pf_ecrlpr_class(rule)}
	anys := _pf_ecrlpr_any(name, c)
	count(anys) > 1
}
