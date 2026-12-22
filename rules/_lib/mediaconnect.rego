package cdk_preflight

import rego.v1

# Shared helpers for the MediaConnect rules (rules/mediaconnect/pf-mediaconnect-*).
# Loaded ahead of every rule (BUNDLED_LIBS); never emits diagnostics.

# Every media stream a template writes: an AWS::MediaConnect::FlowMediaStream, or an element of
# AWS::MediaConnect::Flow.MediaStreams. MediaConnect validates both the same way (CreateFlow answers
# a wrong ClockRate, a misplaced VideoFormat and missing attributes with the sentences of AddFlowMediaStreams). "at" is the property path of the stream.
_pf_mclib_streams contains {"name": name, "at": "Properties", "o": o} if {
	some name in resources_of_type("AWS::MediaConnect::FlowMediaStream")
	o := object.get(input.resources[name], "properties", null)
	_pf_mclib_obj(o)
}

_pf_mclib_streams contains {"name": name, "at": sprintf("Properties.MediaStreams.%d", [i]), "o": o} if {
	some name in resources_of_type("AWS::MediaConnect::Flow")
	l := object.get(input.resources[name], ["properties", "MediaStreams"], null)
	is_array(l)
	some i, o in l
	_pf_mclib_obj(o)
}

_pf_mclib_obj(o) if {
	is_object(o)
	not _pf_ll_marker(o)
}

# The literal MediaStreamType of a stream.
_pf_mclib_type(o) := t if {
	t := o.MediaStreamType
	is_string(t)
}

# Written, and not something an Fn::If may take away.
_pf_mclib_has(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

_pf_mclib_lacks(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

# Attributes.Fmtp of a stream: {} when it is certainly not written, undefined when it cannot be read.
_pf_mclib_fmtp(o) := {} if _pf_mclib_lacks(o, "Attributes")

_pf_mclib_fmtp(o) := {} if {
	_pf_mclib_obj(o.Attributes)
	_pf_mclib_lacks(o.Attributes, "Fmtp")
}

_pf_mclib_fmtp(o) := f if {
	_pf_mclib_obj(o.Attributes)
	f := o.Attributes.Fmtp
	_pf_mclib_obj(f)
}

# The flow a stream belongs to, comparable between resources: the logical ID of the flow, or a literal ARN.
_pf_mclib_flow(s) := s.name if s.at != "Properties"

_pf_mclib_flow(s) := f if {
	s.at == "Properties"
	r := s.o.FlowArn
	is_object(r)
	f := r.__ref
	f in resources_of_type("AWS::MediaConnect::Flow")
}

_pf_mclib_flow(s) := f if {
	s.at == "Properties"
	f := s.o.FlowArn
	is_string(f)
	startswith(f, "arn:")
}

# Two streams of one flow from different resources, ordered so that each pair is seen once. Resources with a
# Condition are left out: the two may never exist together. Two streams inside one Flow.MediaStreams are left out
# too, because only AddFlowMediaStreams has been measured rejecting a duplicate, not CreateFlow.
_pf_mclib_pairs contains [a, b] if {
	some a in _pf_mclib_streams
	some b in _pf_mclib_streams
	[a.name, a.at] < [b.name, b.at]
	_pf_mclib_flow(a) == _pf_mclib_flow(b)
	a.name != b.name
	object.get(input.resources[a.name], "condition", null) == null
	object.get(input.resources[b.name], "condition", null) == null
}

# A literal identifier (a string that is no logical ID, or a number) as text, so 1 and "1" compare equal.
_pf_mclib_key(o, k) := v if {
	v := o[k]
	is_string(v)
	not input.resources[v]
}

_pf_mclib_key(o, k) := sprintf("%d", [v]) if {
	v := o[k]
	is_number(v)
}
