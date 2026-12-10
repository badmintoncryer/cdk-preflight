package cdk_preflight

import rego.v1

# PutResourcePolicy with BlockPublicPolicy: true refuses a policy that lets anyone in:
# an Allow statement whose principal is "*" (or AWS "*") and that has no Condition.
# A statement with a Condition is not judged (the condition can make it non-public).
# An omitted BlockPublicPolicy does not block: such a policy deployed (2026-12-10).
_pf_smrppb_fix := "Name the accounts or roles that need the secret in Principal (or add a Condition such as aws:PrincipalOrgID), or set BlockPublicPolicy to false if public access is really intended"

_pf_smrppb_anyone(pr) if pr == "*"

_pf_smrppb_anyone(pr) if {
	is_object(pr)
	_pf_oval(pr, "AWS") == "*"
}

_pf_smrppb_anyone(pr) if {
	is_object(pr)
	l := object.get(pr, "AWS", [])
	is_array(l)
	some a in l
	a == "*"
}

violation contains make_diag_full("pf-secretsmanager-resource-policy-public-blocked", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%d.Principal", [i]),
	"the statement allows every principal while BlockPublicPolicy is true; PutResourcePolicy fails with \"You can not attach a resource policy that grants Public access to your secret.\"",
	_pf_smrppb_fix, "https://docs.aws.amazon.com/secretsmanager/latest/userguide/determine-acccess_examine-iam-policies.html") if {
	some name in resources_of_type("AWS::SecretsManager::ResourcePolicy")
	_pf_lit(name, "Properties.BlockPublicPolicy") in {true, "true"}
	props := input.resources[name].properties
	is_object(props)
	d := object.get(props, "ResourcePolicy", null)
	is_object(d)
	some pair in _pf_iamlib_stmts(d)
	i := pair[0]
	st := pair[1]
	is_object(st)
	_pf_oval(st, "Effect") == "Allow"
	object.get(st, "Condition", "__pf_absent") == "__pf_absent"
	_pf_smrppb_anyone(object.get(st, "Principal", null))
}
