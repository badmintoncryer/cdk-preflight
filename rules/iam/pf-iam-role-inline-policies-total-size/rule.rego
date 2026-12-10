package cdk_preflight

import rego.v1

# IAM limits the inline policies of a role together, not one by one: the role's
# Policies plus every AWS::IAM::Policy / AWS::IAM::RolePolicy put on it share one
# 10,240-character budget (whitespace not counted). pf-iam-inline-policy-size checks
# each document alone. Here the documents of one role in this template are added up;
# policies added from outside the template only make the total larger, so a template
# that is already over cannot deploy. Each document counts at its lower bound
# (_pf_json_size_min, spaces dropped), a Policies list with Fn::If is not added up,
# and a policy resource with a Condition is left out.
_pf_iamrt_limit := 10240

_pf_iamrt_size(doc) := n if {
	is_object(doc)
	m := json.marshal(doc)
	n := _pf_json_size_min(doc) - count(regex.find_n(` `, m, -1))
}

# A Ref to the role, or a literal name equal to the role's own literal RoleName.
# A literal that merely equals the role's logical id names some other role: a
# role without RoleName gets a generated name, never its logical id.
_pf_iamrt_is(v, r) if {
	is_object(v)
	object.get(v, "__ref", null) == r
}

_pf_iamrt_is(v, r) if {
	is_string(v)
	v == _pf_lit(r, "Properties.RoleName")
}

_pf_iamrt_unconditional(p) if object.get(input.resources[p], "condition", null) == null

# [source, size] for each inline document on role r.
_pf_iamrt_parts(r) := ((_pf_iamrt_own(r) | _pf_iamrt_rolepolicy(r)) | _pf_iamrt_policy(r))

_pf_iamrt_own(r) := {[sprintf("Policies.%d", [it.index]), n] |
	_pf_countable_list(r, "Properties.Policies")
	some it in flatten_list(r, "Properties.Policies")
	n := _pf_iamrt_size(object.get(it.value, "PolicyDocument", null))
}

_pf_iamrt_rolepolicy(r) := {[p, n] |
	some p in resources_of_type("AWS::IAM::RolePolicy")
	_pf_iamrt_unconditional(p)
	_pf_iamrt_is(object.get(input.resources[p], ["properties", "RoleName"], null), r)
	n := _pf_iamrt_size(resolve(p, "Properties.PolicyDocument"))
}

_pf_iamrt_policy(r) := {[p, n] |
	some p in resources_of_type("AWS::IAM::Policy")
	_pf_iamrt_unconditional(p)
	_pf_countable_list(p, "Properties.Roles")
	some it in flatten_list(p, "Properties.Roles")
	_pf_iamrt_is(it.value, r)
	n := _pf_iamrt_size(resolve(p, "Properties.PolicyDocument"))
}

# One document written as its own AWS::IAM::Policy / RolePolicy is
# pf-iam-inline-policy-size's to report; a sum, or a document in the role's Policies, is ours.
_pf_iamrt_own_or_shared(parts) if count(parts) > 1

_pf_iamrt_own_or_shared(parts) if {
	some part in parts
	startswith(part[0], "Policies.")
}

violation contains make_diag_full("pf-iam-role-inline-policies-total-size", "ERROR", r,
	"Properties.Policies",
	sprintf("the inline policies on this role add up to at least %d characters (%s); IAM allows %d in total for a role", [total, detail, _pf_iamrt_limit]),
	"Collapse similar ARNs with a wildcard, or move statements into customer managed policies (AWS::IAM::ManagedPolicy; iam.ManagedPolicy in CDK, where iam.Policy and addToPolicy both write inline policies): each holds 6,144 characters, and a role takes 20 by default (25 max), a user 10 (20 max), a group 10. The inline limit cannot be raised, and minifying does not help because IAM does not count whitespace",
	"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html") if {
	some r in resources_of_type("AWS::IAM::Role")
	parts := _pf_iamrt_parts(r)
	_pf_iamrt_own_or_shared(parts)
	total := sum([n | some part in parts; n := part[1]])
	total > _pf_iamrt_limit
	detail := concat(", ", sort([x | some part in parts; x := sprintf("%s %d", part)]))
}
