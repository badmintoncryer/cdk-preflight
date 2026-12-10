package cdk_preflight

import rego.v1

_pf_kmskps_url := "https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateKey.html"

_pf_kmskps_fix := "Give each statement an Effect, a Principal (or NotPrincipal), an Action and a Resource (\"*\" for the key itself), and write AWS principals as account ids or arn:...:iam::<account>:... ARNs"

# KeyPolicy arrives as a JSON object or as a JSON string (both are valid CloudFormation).
_pf_kmskps_pol(name) := v if {
	v := object.get(input.resources[name].properties, "KeyPolicy", null)
	is_object(v)
}

_pf_kmskps_pol(name) := v if {
	raw := object.get(input.resources[name].properties, "KeyPolicy", null)
	is_string(raw)
	v := json.unmarshal(raw)
	is_object(v)
}

# Statement may be a single object or an array of objects.
_pf_kmskps_stmts(pol) := [s] if {
	s := object.get(pol, "Statement", null)
	is_object(s)
}

_pf_kmskps_stmts(pol) := arr if {
	arr := object.get(pol, "Statement", null)
	is_array(arr)
}

_pf_kmskps_list(v) := [v] if not is_array(v)

_pf_kmskps_list(v) := v if is_array(v)

_pf_kmskps_types := ["AWS::KMS::Key", "AWS::KMS::ReplicaKey"]

violation contains make_diag_full("pf-kms-key-policy-statement", "ERROR", name,
	"Properties.KeyPolicy.Statement",
	"KeyPolicy has no statements; CreateKey fails with MalformedPolicyDocumentException",
	_pf_kmskps_fix, _pf_kmskps_url) if {
	some t in _pf_kmskps_types
	some name in resources_of_type(t)
	pol := _pf_kmskps_pol(name)
	count(_pf_kmskps_stmts(pol)) == 0
}

violation contains make_diag_full("pf-kms-key-policy-statement", "ERROR", name,
	"Properties.KeyPolicy.Statement",
	"KeyPolicy.Statement is missing or not a list/object; CreateKey fails with MalformedPolicyDocumentException",
	_pf_kmskps_fix, _pf_kmskps_url) if {
	some t in _pf_kmskps_types
	some name in resources_of_type(t)
	pol := _pf_kmskps_pol(name)
	not _pf_kmskps_stmts(pol)
}

_pf_kmskps_missing := {
	"Principal": ["Principal", "NotPrincipal", "Policy contains a statement with no principal."],
	"Action": ["Action", "NotAction", "Missing required field Action"],
	"Resource": ["Resource", "NotResource", "Missing required field Resource"],
	"Effect": ["Effect", "Effect", "MalformedPolicyDocumentException"],
}

violation contains make_diag_full("pf-kms-key-policy-statement", "ERROR", name,
	sprintf("Properties.KeyPolicy.Statement.%d", [i]),
	sprintf("statement %d has no %s; CreateKey fails with \"%s\"", [i, field, spec[2]]),
	_pf_kmskps_fix, _pf_kmskps_url) if {
	some t in _pf_kmskps_types
	some name in resources_of_type(t)
	some i, s in _pf_kmskps_stmts(_pf_kmskps_pol(name))
	is_object(s)
	some field, spec in _pf_kmskps_missing
	object.get(s, spec[0], "__pf_absent") == "__pf_absent"
	object.get(s, spec[1], "__pf_absent") == "__pf_absent"
}

_pf_kmskps_principal_ok(p) if p == "*"

_pf_kmskps_principal_ok(p) if regex.match("^[0-9]{12}$", p)

_pf_kmskps_principal_ok(p) if regex.match("^arn:[a-z-]+:(iam|sts)::", p)

violation contains make_diag_full("pf-kms-key-policy-statement", "ERROR", name,
	sprintf("Properties.KeyPolicy.Statement.%d.Principal.AWS", [i]),
	sprintf("AWS principal '%s' is neither *, a 12-digit account id nor an IAM/STS ARN; CreateKey fails with \"Policy contains a statement with one or more invalid principals.\"", [p]),
	_pf_kmskps_fix, _pf_kmskps_url) if {
	some t in _pf_kmskps_types
	some name in resources_of_type(t)
	some i, s in _pf_kmskps_stmts(_pf_kmskps_pol(name))
	is_object(s)
	pr := object.get(s, "Principal", null)
	is_object(pr)
	some p in _pf_kmskps_list(object.get(pr, "AWS", null))
	is_string(p)
	not _pf_kmskps_principal_ok(p)
}

# IAM condition operators (case-sensitive: stringequals is refused). Null takes no IfExists.
_pf_kmskps_cond_op_ok(op) if regex.match(`^((ForAllValues|ForAnyValue):)?((String(Not)?Equals(IgnoreCase)?|String(Not)?Like|Numeric(Not)?Equals|Numeric(LessThan|GreaterThan)(Equals)?|Date(Not)?Equals|Date(LessThan|GreaterThan)(Equals)?|Bool|BinaryEquals|(Not)?IpAddress|Arn(Not)?(Equals|Like))(IfExists)?|Null)$`, op)

# a Fn::If (or other intrinsic) in place of an operator block is not an operator; the engine
# hands it over as a marker object (__conditional / __if_true / __if_false / __ref ...)
_pf_kmskps_cond_op_ok(op) if startswith(op, "Fn::")

_pf_kmskps_cond_op_ok(op) if startswith(op, "__")

_pf_kmskps_cond_op_ok(op) if op == "Ref"

violation contains make_diag_full("pf-kms-key-policy-statement", "ERROR", name,
	sprintf("Properties.KeyPolicy.Statement.%d.Condition", [i]),
	sprintf("statement %d uses the condition operator '%s', which IAM does not know (operators are case-sensitive; Null has no IfExists form); CreateKey fails with MalformedPolicyDocumentException", [i, op]),
	"Use an IAM condition operator such as StringEquals, StringLike, ArnLike, Bool or Null, optionally with ForAnyValue: / ForAllValues: and IfExists",
	"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html") if {
	some t in _pf_kmskps_types
	some name in resources_of_type(t)
	some i, s in _pf_kmskps_stmts(_pf_kmskps_pol(name))
	is_object(s)
	c := object.get(s, "Condition", null)
	is_object(c)
	some op in object.keys(c)
	not _pf_kmskps_cond_op_ok(op)
}

violation contains make_diag_full("pf-kms-key-policy-statement", "ERROR", name,
	"Properties.KeyPolicy",
	"KeyPolicy is a string that is not valid JSON; CreateKey fails with MalformedPolicyDocumentException",
	"Write KeyPolicy as a JSON object (CloudFormation serializes it), or fix the JSON string",
	_pf_kmskps_url) if {
	some t in _pf_kmskps_types
	some name in resources_of_type(t)
	raw := _pf_lit(name, "Properties.KeyPolicy")
	is_string(raw)
	not json.is_valid(raw)
}

# An assumed-role session principal is arn:<partition>:sts::<account>:assumed-role/<role>/<session>,
# and a role session name has at least two characters. Without the session part, or with a
# one-character one, CreateKey refuses the ARN itself (InvalidArnException, measured 2026-12-10
# us-east-1 for assumed-role/<role>, assumed-role/<role>/ and assumed-role/<role>/s).
_pf_kmskps_bad_session(p) if {
	regex.match(`^arn:[a-z-]+:sts::[0-9]{12}:assumed-role/`, p)
	not regex.match(`^arn:[a-z-]+:sts::[0-9]{12}:assumed-role/[^/]+/[^/]{2,}$`, p)
}

violation contains make_diag_full("pf-kms-key-policy-statement", "ERROR", name,
	sprintf("Properties.KeyPolicy.Statement.%d.Principal.AWS", [i]),
	sprintf("AWS principal '%s' is an assumed-role ARN without a role session name of at least two characters; CreateKey fails with \"An ARN in the specified key policy is invalid.\"", [p]),
	"Write an assumed-role principal as arn:<partition>:sts::<account>:assumed-role/<role>/<session> with a session name of 2 to 64 characters, or name the role itself (arn:<partition>:iam::<account>:role/<role>)",
	"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html#principal-role-session") if {
	some t in _pf_kmskps_types
	some name in resources_of_type(t)
	some i, s in _pf_kmskps_stmts(_pf_kmskps_pol(name))
	is_object(s)
	pr := object.get(s, "Principal", null)
	is_object(pr)
	some p in _pf_kmskps_list(object.get(pr, "AWS", null))
	is_string(p)
	_pf_kmskps_bad_session(p)
}
