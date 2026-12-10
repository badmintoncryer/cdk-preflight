package cdk_preflight

import rego.v1

# The bundled engine checks the ASL schema (E3601) only for the top-level States:
# a state inside a Parallel branch or a Map ItemProcessor / Iterator without a
# valid Type, a Task without Resource, a Choice without Choices or a Wait with no
# wait time passes synth clean (measured 2026-12-10, engine of aws-cdk-lib in this
# repo) and CreateStateMachine rejects it. The top level is left to E3601, so only
# nested scopes are judged here. Parallel without Branches is
# pf-sfn-asl-branch-shape, at every depth.

_pf_sfnnest_url := "https://docs.aws.amazon.com/step-functions/latest/dg/statemachine-structure.html"

_pf_sfnnest_types := {"Task", "Wait", "Pass", "Succeed", "Fail", "Choice", "Parallel", "Map"}

_pf_sfnnest_wait := ["Seconds", "SecondsPath", "Timestamp", "TimestampPath"]

_pf_sfnnest_state contains [name, p, sname, st] if {
	some [name, p, s, sname, st] in _pf_sfnlib_states
	p != "States"
}

violation contains make_diag_full("pf-sfn-asl-nested-state-required", "ERROR", name,
	_pf_sfnlib_path(name, p, sname),
	sprintf("nested state '%s' has no Type; CreateStateMachine fails with \"SCHEMA_VALIDATION_FAILED: The field 'Type' is required\"", [sname]),
	"Give the state a Type: one of Task, Wait, Pass, Succeed, Fail, Choice, Parallel, Map",
	_pf_sfnnest_url) if {
	some [name, p, sname, st] in _pf_sfnnest_state
	not _pf_sfnlib_has(st, "Type")
}

violation contains make_diag_full("pf-sfn-asl-nested-state-required", "ERROR", name,
	sprintf("%s.Type", [_pf_sfnlib_path(name, p, sname)]),
	sprintf("nested state '%s' has Type '%s' (state types are case-sensitive); CreateStateMachine fails with \"SCHEMA_VALIDATION_FAILED: The field 'Type' should have one of these values: [Task, Wait, Pass, Succeed, Fail, Choice, Parallel, Map]\"", [sname, t]),
	sprintf("Spell the type exactly as '%s'", [known]),
	_pf_sfnnest_url) if {
	some [name, p, sname, st] in _pf_sfnnest_state
	t := object.get(st, "Type", null)
	is_string(t)
	not t in _pf_sfnnest_types
	# Only a known type in the wrong case: a type AWS adds later can never collide
	# with one of these case-insensitively, so the list cannot go stale on us.
	some known in _pf_sfnnest_types
	lower(t) == lower(known)
}

violation contains make_diag_full("pf-sfn-asl-nested-state-required", "ERROR", name,
	_pf_sfnlib_path(name, p, sname),
	sprintf("nested %s state '%s' has no %s; CreateStateMachine fails with \"SCHEMA_VALIDATION_FAILED: These fields are required: [%s]\"", [t, sname, req, req]),
	sprintf("Add %s to the %s state (a Task names the integration or function ARN it calls; a Choice lists its rules)", [req, t]),
	_pf_sfnnest_url) if {
	some [name, p, sname, st] in _pf_sfnnest_state
	some [t, req] in [["Task", "Resource"], ["Choice", "Choices"]]
	object.get(st, "Type", null) == t
	not _pf_sfnlib_has(st, req)
}

violation contains make_diag_full("pf-sfn-asl-nested-state-required", "ERROR", name,
	_pf_sfnlib_path(name, p, sname),
	sprintf("nested Wait state '%s' has none of Seconds / SecondsPath / Timestamp / TimestampPath; CreateStateMachine fails with \"SCHEMA_VALIDATION_FAILED: This object should have only one of the following fields: [SecondsPath, Seconds, TimestampPath, Timestamp]\"", [sname]),
	"Give the Wait state exactly one of Seconds, Timestamp, SecondsPath or TimestampPath (JSONata states: Seconds or Timestamp)",
	_pf_sfnnest_url) if {
	some [name, p, sname, st] in _pf_sfnnest_state
	object.get(st, "Type", null) == "Wait"
	every k in _pf_sfnnest_wait {
		not _pf_sfnlib_has(st, k)
	}
}
