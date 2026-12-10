package cdk_preflight

import rego.v1

# PutResourcePolicy runs its own policy grammar: Version, Effect, Action and
# Resource are required, Statement cannot be empty, and NotAction is refused.
# A lower-case "allow" is accepted (stored as Allow), so Effect is compared
# case-insensitively. Each block quotes the service's own message.
_pf_kinrpf_url := "https://docs.aws.amazon.com/kinesis/latest/APIReference/API_PutResourcePolicy.html"

_pf_kinrpf_fix := "Write a 2012-10-17 policy whose statements each have Effect (Allow or Deny), Principal, Action and Resource"

_pf_kinrpf_doc(name) := d if d := _pf_kinlib_obj(_pf_kinlib_props(name), "ResourcePolicy")

_pf_kinrpf_msg(what, said) := sprintf("%v; PutResourcePolicy fails with \"Policy validation error: %v\"", [what, said])

violation contains make_diag_full("pf-kinesis-resource-policy-required-fields", "ERROR", name,
	"Properties.ResourcePolicy.Version",
	_pf_kinrpf_msg("the policy has no Version", "Missing required field Version"),
	_pf_kinrpf_fix, _pf_kinrpf_url) if {
	some name in resources_of_type("AWS::Kinesis::ResourcePolicy")
	not _pf_kinlib_has(_pf_kinrpf_doc(name), "Version")
}

violation contains make_diag_full("pf-kinesis-resource-policy-required-fields", "ERROR", name,
	"Properties.ResourcePolicy.Version",
	_pf_kinrpf_msg(sprintf("Version '%v' is not 2012-10-17 or 2008-10-17", [v]), "The policy must contain a valid version string"),
	_pf_kinrpf_fix, _pf_kinrpf_url) if {
	some name in resources_of_type("AWS::Kinesis::ResourcePolicy")
	v := _pf_kinrpf_doc(name).Version
	is_string(v)
	not v in {"2012-10-17", "2008-10-17"}
}

violation contains make_diag_full("pf-kinesis-resource-policy-required-fields", "ERROR", name,
	"Properties.ResourcePolicy.Statement",
	_pf_kinrpf_msg("Statement is an empty list", "Could not parse the policy: Statement is empty!"),
	_pf_kinrpf_fix, _pf_kinrpf_url) if {
	some name in resources_of_type("AWS::Kinesis::ResourcePolicy")
	sts := _pf_kinrpf_doc(name).Statement
	is_array(sts)
	count(sts) == 0
}

violation contains make_diag_full("pf-kinesis-resource-policy-required-fields", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%v", [i]),
	_pf_kinrpf_msg(sprintf("statement %v has no Effect", [i]), "Missing required field Effect"),
	_pf_kinrpf_fix, _pf_kinrpf_url) if {
	some [name, i, s] in _pf_kinlib_statements
	not _pf_kinlib_has(s, "Effect")
}

violation contains make_diag_full("pf-kinesis-resource-policy-required-fields", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%v.Effect", [i]),
	_pf_kinrpf_msg(sprintf("statement %v has Effect '%v'", [i, e]), sprintf("Invalid effect: %v", [e])),
	_pf_kinrpf_fix, _pf_kinrpf_url) if {
	some [name, i, s] in _pf_kinlib_statements
	e := s.Effect
	is_string(e)
	not lower(e) in {"allow", "deny"}
}

violation contains make_diag_full("pf-kinesis-resource-policy-required-fields", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%v", [i]),
	_pf_kinrpf_msg(sprintf("statement %v has no Action", [i]), "Missing required field Action"),
	_pf_kinrpf_fix, _pf_kinrpf_url) if {
	some [name, i, s] in _pf_kinlib_statements
	not _pf_kinlib_has(s, "Action")
	not _pf_kinlib_has(s, "NotAction")
}

violation contains make_diag_full("pf-kinesis-resource-policy-required-fields", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%v.Action", [i]),
	_pf_kinrpf_msg(sprintf("statement %v has an empty Action list", [i]), "Missing required field Action cannot be empty!"),
	_pf_kinrpf_fix, _pf_kinrpf_url) if {
	some [name, i, s] in _pf_kinlib_statements
	a := s.Action
	is_array(a)
	count(a) == 0
}

violation contains make_diag_full("pf-kinesis-resource-policy-required-fields", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%v.NotAction", [i]),
	_pf_kinrpf_msg(sprintf("statement %v uses NotAction", [i]), "Has prohibited field NotAction"),
	_pf_kinrpf_fix, _pf_kinrpf_url) if {
	some [name, i, s] in _pf_kinlib_statements
	_pf_kinlib_has(s, "NotAction")
}

violation contains make_diag_full("pf-kinesis-resource-policy-required-fields", "ERROR", name,
	sprintf("Properties.ResourcePolicy.Statement.%v", [i]),
	_pf_kinrpf_msg(sprintf("statement %v has no Resource", [i]), "Missing required field Resource"),
	_pf_kinrpf_fix, _pf_kinrpf_url) if {
	some [name, i, s] in _pf_kinlib_statements
	not _pf_kinlib_has(s, "Resource")
	not _pf_kinlib_has(s, "NotResource")
}
