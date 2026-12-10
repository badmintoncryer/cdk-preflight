package cdk_preflight

import rego.v1

# IAM limits the inline policies of a user or group together, not one by one: the
# entity's Policies plus every AWS::IAM::UserPolicy / GroupPolicy and AWS::IAM::Policy
# put on it share one budget (user 2,048, group 5,120 characters, whitespace not
# counted). pf-iam-inline-policy-size checks each document alone, and judges a single
# AWS::IAM::Policy against the role limit (10,240). Here the documents of one user or
# group in this template are added up; policies added from outside the template only
# make the total larger. Each document counts at its lower bound (_pf_json_size_min,
# spaces dropped), a list with Fn::If is not added up, and a policy resource with a
# Condition is left out. Measured on both kinds (fail = user, fail.group = group).
_pf_iamug_kinds := {
	"AWS::IAM::User": {"limit": 2048, "name": "UserName", "single": "AWS::IAM::UserPolicy", "list": "Users", "word": "user"},
	"AWS::IAM::Group": {"limit": 5120, "name": "GroupName", "single": "AWS::IAM::GroupPolicy", "list": "Groups", "word": "group"},
}

_pf_iamug_size(doc) := n if {
	is_object(doc)
	m := json.marshal(doc)
	n := _pf_json_size_min(doc) - count(regex.find_n(` `, m, -1))
}

# A Ref to the entity, or a literal name equal to the entity's own literal name.
_pf_iamug_is(v, r, k) if {
	is_object(v)
	object.get(v, "__ref", null) == r
}

_pf_iamug_is(v, r, k) if {
	is_string(v)
	v == _pf_lit(r, sprintf("Properties.%s", [k.name]))
}

_pf_iamug_unconditional(p) if object.get(input.resources[p], "condition", null) == null

# [source, size] for each inline document on entity r.
_pf_iamug_parts(r, k) := ((_pf_iamug_own(r) | _pf_iamug_single(r, k)) | _pf_iamug_policy(r, k))

_pf_iamug_own(r) := {[sprintf("Policies.%d", [it.index]), n] |
	_pf_countable_list(r, "Properties.Policies")
	some it in flatten_list(r, "Properties.Policies")
	n := _pf_iamug_size(object.get(it.value, "PolicyDocument", null))
}

_pf_iamug_single(r, k) := {[p, n] |
	some p in resources_of_type(k.single)
	_pf_iamug_unconditional(p)
	_pf_iamug_is(object.get(input.resources[p], ["properties", k.name], null), r, k)
	n := _pf_iamug_size(resolve(p, "Properties.PolicyDocument"))
}

_pf_iamug_policy(r, k) := {[p, n] |
	some p in resources_of_type("AWS::IAM::Policy")
	_pf_iamug_unconditional(p)
	_pf_countable_list(p, sprintf("Properties.%s", [k.list]))
	some it in flatten_list(p, sprintf("Properties.%s", [k.list]))
	_pf_iamug_is(it.value, r, k)
	n := _pf_iamug_size(resolve(p, "Properties.PolicyDocument"))
}

# One document written as its own AWS::IAM::UserPolicy / GroupPolicy is
# pf-iam-inline-policy-size's to report; a sum, a document in the entity's
# Policies, or an AWS::IAM::Policy (judged there against 10,240) is ours.
_pf_iamug_ours(parts, k) if count(parts) > 1

_pf_iamug_ours(parts, k) if {
	some part in parts
	not input.resources[part[0]]
}

_pf_iamug_ours(parts, k) if {
	some part in parts
	input.resources[part[0]].type == "AWS::IAM::Policy"
}

violation contains make_diag_full("pf-iam-user-group-inline-policies-total-size", "ERROR", r,
	"Properties.Policies",
	sprintf("the inline policies on this %s add up to at least %d characters (%s); IAM allows %d in total for a %s", [k.word, total, detail, k.limit, k.word]),
	"Collapse similar ARNs with a wildcard, or move statements into customer managed policies (AWS::IAM::ManagedPolicy; iam.ManagedPolicy in CDK, where iam.Policy and addToPolicy both write inline policies): each holds 6,144 characters, and a user takes 10 by default (20 max), a group 10. The inline totals (user 2,048, group 5,120) cannot be raised, and minifying does not help because IAM does not count whitespace",
	"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html") if {
	some t, k in _pf_iamug_kinds
	some r in resources_of_type(t)
	parts := _pf_iamug_parts(r, k)
	_pf_iamug_ours(parts, k)
	total := sum([n | some part in parts; n := part[1]])
	total > k.limit
	detail := concat(", ", sort([x | some part in parts; x := sprintf("%s %d", part)]))
}
