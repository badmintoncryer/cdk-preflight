package cdk_preflight

import rego.v1

# PutResourcePolicy checks the grammar of a secret's resource policy itself. The bundled
# engine reads the document as an opaque object (2026-12-10: none of these is flagged).
# Each block was measured on its own fail template. Only literal values in an object
# document are judged; a JSON string document, an intrinsic value and an Fn::If
# statement are skipped. NotAction / NotResource / NotPrincipal count as present.
_pf_smrpd_url := "https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_resource-policies.html"

_pf_smrpd_docs contains [name, d] if {
	some name in resources_of_type("AWS::SecretsManager::ResourcePolicy")
	props := input.resources[name].properties
	is_object(props)
	d := object.get(props, "ResourcePolicy", null)
	is_object(d)
	not _pf_iamlib_marker(d)
}

_pf_smrpd_stmts contains [name, i, st] if {
	some x in _pf_smrpd_docs
	name := x[0]
	some pair in _pf_iamlib_stmts(x[1])
	i := pair[0]
	st := pair[1]
	is_object(st)
}

_pf_smrpd_absent(st, keys) if {
	every k in keys {
		object.get(st, k, "__pf_absent") == "__pf_absent"
	}
}

# An action of another service (s3:GetObject). "*" and secretsmanager:* are fine.
violation contains make_diag_full("pf-secretsmanager-resource-policy-document", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%d.Action", [i]),
	sprintf("action '%s' belongs to another service; PutResourcePolicy fails with \"The Action element can contain only * or secretsmanager actions.\"", [a]),
	"A secret's resource policy can only grant secretsmanager:* actions (or \"*\"); grant other services' actions in their own policies",
	_pf_smrpd_url) if {
	some x in _pf_smrpd_stmts
	name := x[0]
	i := x[1]
	some a in _pf_iamlib_list(object.get(x[2], "Action", []))
	is_string(a)
	contains(a, ":")
	lower(split(a, ":")[0]) != "secretsmanager"
}

violation contains make_diag_full("pf-secretsmanager-resource-policy-document", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%d", [i]),
	"the statement has no Resource; PutResourcePolicy fails with \"A required element is missing from the policy.\"",
	"Add \"Resource\": \"*\" (in a secret's resource policy, * means this secret)",
	_pf_smrpd_url) if {
	some x in _pf_smrpd_stmts
	name := x[0]
	i := x[1]
	_pf_smrpd_absent(x[2], ["Resource", "NotResource"])
}

violation contains make_diag_full("pf-secretsmanager-resource-policy-document", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%d", [i]),
	"the statement has no Effect; PutResourcePolicy fails with \"This resource policy contains a syntax error.\"",
	"Add \"Effect\": \"Allow\" or \"Effect\": \"Deny\"",
	_pf_smrpd_url) if {
	some x in _pf_smrpd_stmts
	name := x[0]
	i := x[1]
	_pf_smrpd_absent(x[2], ["Effect"])
}

violation contains make_diag_full("pf-secretsmanager-resource-policy-document", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%d", [i]),
	"the statement has no Principal; PutResourcePolicy fails with \"This resource policy contains a syntax error.\"",
	"A resource policy must say who it applies to: add Principal, for example {\"AWS\": \"arn:aws:iam::<account>:role/<name>\"}",
	_pf_smrpd_url) if {
	some x in _pf_smrpd_stmts
	name := x[0]
	i := x[1]
	_pf_smrpd_absent(x[2], ["Principal", "NotPrincipal"])
}

violation contains make_diag_full("pf-secretsmanager-resource-policy-document", "ERROR", name,
	"Properties.ResourcePolicy.Statement",
	"the policy has an empty Statement list; PutResourcePolicy fails with \"This resource policy contains a syntax error.\"",
	"Add at least one statement, or remove the AWS::SecretsManager::ResourcePolicy (DeleteResourcePolicy is what an empty policy would mean)",
	_pf_smrpd_url) if {
	some x in _pf_smrpd_docs
	name := x[0]
	s := object.get(x[1], "Statement", null)
	is_array(s)
	count(s) == 0
}

violation contains make_diag_full("pf-secretsmanager-resource-policy-document", "ERROR", name,
	"Properties.ResourcePolicy.Version",
	sprintf("Version '%s' is not a policy language version; PutResourcePolicy fails with \"This resource policy contains a syntax error.\"", [v]),
	"Use \"Version\": \"2012-10-17\" (the only other version is the legacy 2008-10-17)",
	_pf_smrpd_url) if {
	some x in _pf_smrpd_docs
	name := x[0]
	v := object.get(x[1], "Version", null)
	is_string(v)
	not v in {"2012-10-17", "2008-10-17"}
}
