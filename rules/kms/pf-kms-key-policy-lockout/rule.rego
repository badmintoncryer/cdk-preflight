package cdk_preflight

import rego.v1

_pf_kmslock_url := "https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html"

_pf_kmslock_fix := "Keep the default statement (Principal arn:aws:iam::<account>:root, Action kms:*, Resource *) or another Allow that covers kms:PutKeyPolicy for a principal in this account"

# KeyPolicy arrives as a JSON object or as a JSON string (both are valid CloudFormation).
_pf_kmslock_pol(name) := v if {
	v := object.get(input.resources[name].properties, "KeyPolicy", null)
	is_object(v)
}

_pf_kmslock_pol(name) := v if {
	raw := object.get(input.resources[name].properties, "KeyPolicy", null)
	is_string(raw)
	v := json.unmarshal(raw)
	is_object(v)
}

# Statement may be a single object or an array of objects.
_pf_kmslock_stmts(pol) := [s] if {
	s := object.get(pol, "Statement", null)
	is_object(s)
}

_pf_kmslock_stmts(pol) := arr if {
	arr := object.get(pol, "Statement", null)
	is_array(arr)
}

_pf_kmslock_list(v) := [v] if not is_array(v)

_pf_kmslock_list(v) := v if is_array(v)

_pf_kmslock_types := ["AWS::KMS::Key", "AWS::KMS::ReplicaKey"]

# The account check uses data.cdk_preflight.deploy_account (enforce mode); without it any account counts as ours.
_pf_kmslock_acct(a) if a == data.cdk_preflight.deploy_account

_pf_kmslock_acct(_) if not data.cdk_preflight.deploy_account

_pf_kmslock_ours(p) if p == "*"

_pf_kmslock_ours(p) if {
	regex.match("^[0-9]{12}$", p)
	_pf_kmslock_acct(p)
}

_pf_kmslock_ours(p) if {
	parts := split(p, ":")
	count(parts) >= 6
	parts[0] == "arn"
	parts[2] in ["iam", "sts"]
	_pf_kmslock_acct(parts[4])
}

# unresolved principals (intrinsics) may well be ours
_pf_kmslock_ours(p) if not is_string(p)

_pf_kmslock_covers(a) if not is_string(a)

_pf_kmslock_covers(a) if {
	is_string(a)
	pat := replace(lower(a), "*", ".*")
	regex.match(sprintf("^%s$", [pat]), "kms:putkeypolicy")
}

_pf_kmslock_grants(s) if {
	is_object(s)
	_pf_kmslock_allows(s)
	pr := object.get(s, "Principal", null)
	_pf_kmslock_principal_ours(pr)
	_pf_kmslock_action_covers(s)
	_pf_kmslock_resource_covers(s)
}

# A statement applies to the new key only if its Resource can name it. The key id is not
# known before CreateKey, so a Resource list of literal ARNs without wildcards never does
# (CreateKey answers with the lockout error, measured 2026-12-09). A missing Resource
# (pf-kms-key-policy-statement), NotResource, a wildcard or an unreadable value may.
_pf_kmslock_resource_covers(s) if not "Resource" in object.keys(s)

_pf_kmslock_resource_covers(s) if {
	some r in _pf_kmslock_list(s.Resource)
	not _pf_kmslock_exact_arn(r)
}

_pf_kmslock_resource_covers(s) if s.Resource == []

_pf_kmslock_exact_arn(r) if {
	is_string(r)
	startswith(r, "arn:")
	not contains(r, "*")
	not contains(r, "?")
}

# A statement without Effect is a malformed policy (Effect is required), so it is
# read as granting: the rule then never claims a lockout over it.
_pf_kmslock_allows(s) if not "Effect" in object.keys(s)

_pf_kmslock_allows(s) if s.Effect == "Allow"

# NotPrincipal / NotAction statements are treated as granting (never a false positive)
_pf_kmslock_grants(s) if {
	is_object(s)
	_pf_kmslock_allows(s)
	object.get(s, "NotPrincipal", "__pf_absent") != "__pf_absent"
}

# Effect の値が参照などで読めない文は Allow でありうるので、許可しうる側に数える。
_pf_kmslock_grants(s) if {
	is_object(s)
	not is_string(object.get(s, "Effect", "__pf_absent"))
	pr := object.get(s, "Principal", null)
	_pf_kmslock_principal_ours(pr)
	_pf_kmslock_action_covers(s)
	_pf_kmslock_resource_covers(s)
}

_pf_kmslock_principal_ours(pr) if pr == "*"

_pf_kmslock_principal_ours(pr) if {
	is_object(pr)
	some p in _pf_kmslock_list(object.get(pr, "AWS", []))
	_pf_kmslock_ours(p)
}

_pf_kmslock_action_covers(s) if {
	some a in _pf_kmslock_list(object.get(s, "Action", []))
	_pf_kmslock_covers(a)
}

_pf_kmslock_action_covers(s) if object.get(s, "NotAction", "__pf_absent") != "__pf_absent"

_pf_kmslock_action_covers(s) if {
	a := object.get(s, "Action", null)
	not is_string(a)
	not is_array(a)
	a != null
}

violation contains make_diag_full("pf-kms-key-policy-lockout", "ERROR", name,
	"Properties.KeyPolicy",
	"no principal of this account is left able to call kms:PutKeyPolicy on this key (no Allow grants it with Resource * or a wildcard, or an unconditional Deny takes it away), so the key would become unmanageable; CreateKey fails with \"The new key policy will not allow you to update the key policy in the future.\"",
	_pf_kmslock_fix, _pf_kmslock_url) if {
	some t in _pf_kmslock_types
	some name in resources_of_type(t)
	pol := _pf_kmslock_pol(name)
	not resolve(name, "Properties.BypassPolicyLockoutSafetyCheck") in {true, "true"}
	stmts := _pf_kmslock_stmts(pol)
	count(stmts) > 0
	_pf_kmslock_locked(stmts)
}

_pf_kmslock_locked(stmts) if not _pf_kmslock_any(stmts)

# An unconditional Deny of kms:PutKeyPolicy to everyone, or to the deploying account as a
# whole, overrides any Allow (CreateKey answers with the lockout error, measured 2026-12-09).
_pf_kmslock_locked(stmts) if {
	some s in stmts
	_pf_kmslock_denies(s)
}

_pf_kmslock_denies(s) if {
	is_object(s)
	s.Effect == "Deny"
	not "Condition" in object.keys(s)
	not "NotPrincipal" in object.keys(s)
	not "NotAction" in object.keys(s)
	not "NotResource" in object.keys(s)
	_pf_kmslock_deny_principal(object.get(s, "Principal", null))
	some a in _pf_kmslock_list(object.get(s, "Action", []))
	is_string(a)
	_pf_kmslock_covers(a)
	some r in _pf_kmslock_list(object.get(s, "Resource", []))
	r == "*"
}

_pf_kmslock_deny_principal(pr) if pr == "*"

_pf_kmslock_deny_principal(pr) if {
	is_object(pr)
	some p in _pf_kmslock_list(object.get(pr, "AWS", []))
	_pf_kmslock_whole_account(p)
}

_pf_kmslock_whole_account(p) if p == "*"

# The deploying account's root or id (known in enforce mode, where Fn::Sub / Fn::Join over
# AWS::AccountId also resolve to it).
_pf_kmslock_whole_account(p) if {
	is_string(p)
	regex.match(`^([0-9]{12}|arn:[a-z-]+:iam::[0-9]{12}:root)$`, p)
	contains(p, sprintf("%s", [data.cdk_preflight.deploy_account]))
}

_pf_kmslock_any(stmts) if {
	some s in stmts
	_pf_kmslock_grants(s)
}
