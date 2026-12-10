package cdk_preflight

import rego.v1

# A policy name holds at most 128 characters. The bundled engine checks it on
# AWS::IAM::Policy / RolePolicy / UserPolicy / GroupPolicy and InstanceProfileName
# (F3033), but not on a role's, user's or group's own Policies list nor on
# ManagedPolicyName; those two are judged here.
_pf_iampnl_max := 128

_pf_iampnl_names contains [name, path, v] if {
	some t in {"AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"}
	some name in resources_of_type(t)
	some it in flatten_list(name, "Properties.Policies")
	path := sprintf("Properties.Policies.%d.PolicyName", [it.index])
	v := _pf_lit(name, path)
	is_string(v)
}

_pf_iampnl_names contains [name, "Properties.ManagedPolicyName", v] if {
	some name in resources_of_type("AWS::IAM::ManagedPolicy")
	v := _pf_lit(name, "Properties.ManagedPolicyName")
	is_string(v)
}

violation contains make_diag_full("pf-iam-policy-name-length", "ERROR", name,
	path,
	sprintf("policy name '%s' is %d characters; IAM accepts at most %d (\"Member must have length less than or equal to 128\")", [v, count(v), _pf_iampnl_max]),
	"Shorten the name to 128 characters or fewer, or leave ManagedPolicyName out and let CloudFormation generate one",
	"https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutRolePolicy.html") if {
	some [name, path, v] in _pf_iampnl_names
	count(v) > _pf_iampnl_max
}
