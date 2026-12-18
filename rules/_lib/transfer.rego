package cdk_preflight

import rego.v1

# Transfer Family helpers shared by the workflow rules.

# The step objects of a workflow, from Steps and OnExceptionSteps (CreateWorkflow validates both lists the same way).
# A step that is a reference or a dynamic value is skipped: its keys cannot be read.
_pf_transferlib_steps(name) := {{"prop": prop, "i": it.index, "step": it.value} |
	some prop in ["Steps", "OnExceptionSteps"]
	some it in flatten_list(name, sprintf("Properties.%s", [prop]))
	is_object(it.value)
	not _pf_marker(it.value)
}

# The step-details key CreateWorkflow expects for each step type.
_pf_transferlib_details_key := {
	"COPY": "CopyStepDetails",
	"CUSTOM": "CustomStepDetails",
	"DECRYPT": "DecryptStepDetails",
	"DELETE": "DeleteStepDetails",
	"TAG": "TagStepDetails",
}

# The step-details keys a step writes.
_pf_transferlib_written_details(step) := {k | some k, _ in step; endswith(k, "StepDetails")}

# The literal Type of a step (undefined when absent or not a literal string).
_pf_transferlib_type(step) := t if {
	t := step.Type
	is_string(t)
}

# ---- Server

_pf_transferlib_props(name) := p if {
	p := input.resources[name].properties
	is_object(p)
}

_pf_transferlib_absent(name, key) if object.get(_pf_transferlib_props(name), key, "__pf_absent") == "__pf_absent"

# The literal protocols a server lists (a value that is not a literal is left out).
_pf_transferlib_protocols(name) := {upper(v) |
	some it in flatten_list(name, "Properties.Protocols")
	v := it.value
	_pf_is_lit(v)
	is_string(v)
}

# The server's identity provider type: the literal, or the service default when the property is omitted.
_pf_transferlib_idp(name) := upper(t) if {
	t := _pf_lit(name, "Properties.IdentityProviderType")
	is_string(t)
}

_pf_transferlib_idp(name) := _pf_default("_lib/transfer", "IdentityProviderType") if _pf_transferlib_absent(name, "IdentityProviderType")

# The server's endpoint type: the literal, or the service default when the property is omitted.
_pf_transferlib_endpoint(name) := upper(t) if {
	t := _pf_lit(name, "Properties.EndpointType")
	is_string(t)
}

_pf_transferlib_endpoint(name) := _pf_default("_lib/transfer", "EndpointType") if _pf_transferlib_absent(name, "EndpointType")
