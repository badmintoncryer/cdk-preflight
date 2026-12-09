package cdk_preflight

import rego.v1

# Statement shapes a DynamoDB resource policy refuses at CreateTable / PutResourcePolicy,
# beyond the missing Principal (pf-dynamodb-resource-policy-principal): NotPrincipal is
# prohibited outright, Action is required, and every action must belong to DynamoDB.
# IAM's own policy grammar allows all three, so nothing before the deploy objects
# (emulator sweep 2026-12-09, confirmed on AWS).

_pf_ddbrps_url := "https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-considerations.html"

_pf_ddbrps_stmts := "Properties.ResourcePolicy.PolicyDocument.Statement"

violation contains make_diag_full("pf-dynamodb-resource-policy-statement", "ERROR", name,
	sprintf("%s.%d.NotPrincipal", [_pf_ddbrps_stmts, s.index]),
	sprintf("Resource policy statement %d uses NotPrincipal; DynamoDB fails with \"Invalid policy document: Has prohibited field NotPrincipal\"", [s.index]),
	"Name the principals with Principal (a Deny statement can exclude callers with a Condition such as aws:PrincipalArn)",
	_pf_ddbrps_url) if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	some s in flatten_list(name, _pf_ddbrps_stmts)
	_pf_raw_present(name, sprintf("%s.%d.NotPrincipal", [_pf_ddbrps_stmts, s.index]))
}

violation contains make_diag_full("pf-dynamodb-resource-policy-statement", "ERROR", name,
	sprintf("%s.%d", [_pf_ddbrps_stmts, s.index]),
	sprintf("Resource policy statement %d has no Action; DynamoDB fails with \"Invalid policy document: Missing required field Action\"", [s.index]),
	"Add the dynamodb: actions the statement allows or denies",
	_pf_ddbrps_url) if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	some s in flatten_list(name, _pf_ddbrps_stmts)
	_pf_lit_container(name, sprintf("%s.%d", [_pf_ddbrps_stmts, s.index]))
	not _pf_raw_present(name, sprintf("%s.%d.Action", [_pf_ddbrps_stmts, s.index]))
	not _pf_raw_present(name, sprintf("%s.%d.NotAction", [_pf_ddbrps_stmts, s.index]))
}

_pf_ddbrps_actions(name, i) := [a] if {
	a := _pf_lit(name, sprintf("%s.%d.Action", [_pf_ddbrps_stmts, i]))
}

_pf_ddbrps_actions(name, i) := acts if {
	p := sprintf("%s.%d.Action", [_pf_ddbrps_stmts, i])
	not _pf_lit(name, p)
	acts := [a |
		some e in flatten_list(name, p)
		q := sprintf("%s.%d", [p, e.index])
		a := _pf_lit(name, q)
	]
}

violation contains make_diag_full("pf-dynamodb-resource-policy-statement", "ERROR", name,
	sprintf("%s.%d.Action", [_pf_ddbrps_stmts, s.index]),
	sprintf("Resource policy statement %d grants action '%s' of another service; DynamoDB fails with \"Action field includes AWS services that are inconsistent with specified vendor\"", [s.index, a]),
	"Keep only dynamodb: actions in a table's resource policy",
	_pf_ddbrps_url) if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	some s in flatten_list(name, _pf_ddbrps_stmts)
	some a in _pf_ddbrps_actions(name, s.index)
	is_string(a)
	parts := regex.find_all_string_submatch_n(`^([A-Za-z0-9-]+):`, a, 1)
	count(parts) == 1
	lower(parts[0][1]) != "dynamodb"
}
