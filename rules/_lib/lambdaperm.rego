package cdk_preflight

import rego.v1

# Resource-based permissions on Lambda functions in this template. A service that
# calls a function (EventBridge, SNS, Cognito) needs an AWS::Lambda::Permission that
# lets its principal invoke the function; nothing checks this at deploy time, so a
# missing one shows up as every call failing afterwards. These helpers say that no
# permission in the template grants it. Whenever any permission cannot be read in
# full (a literal function name, an imported value, an intrinsic principal), they
# say nothing: that permission might be the one.

# The function a FunctionName / target value points at: the logical id of an
# AWS::Lambda::Function, through Ref (resolve() gives the id) or Fn::GetAtt Arn.
_pf_lamperm_fn(v) := v if {
	is_string(v)
	v in resources_of_type("AWS::Lambda::Function")
}

_pf_lamperm_fn(v) := r if {
	is_object(v)
	_pf_oval(v, "__kind") == "getatt:Arn"
	r := _pf_oval(v, "__ref")
	r in resources_of_type("AWS::Lambda::Function")
}

# Some resource in this template, through Ref or Fn::GetAtt.
_pf_lamperm_ref(v) := v if {
	is_string(v)
	input.resources[v]
}

_pf_lamperm_ref(v) := r if {
	is_object(v)
	r := _pf_oval(v, "__ref")
	input.resources[r]
}

_pf_lamperm_readable(p) if {
	_pf_lamperm_ref(resolve(p, "Properties.FunctionName"))
	_pf_lit(p, "Properties.Principal")
	_pf_lit(p, "Properties.Action")
}

_pf_lamperm_unreadable if {
	some p in resources_of_type("AWS::Lambda::Permission")
	not _pf_lamperm_readable(p)
}

_pf_lamperm_invoke_actions := {"lambda:InvokeFunction", "lambda:*", "*"}

_pf_lamperm_grants(fn, svc) if {
	some p in resources_of_type("AWS::Lambda::Permission")
	_pf_lamperm_ref(resolve(p, "Properties.FunctionName")) == fn
	_pf_lit(p, "Properties.Principal") in {svc, "*"}
	_pf_lit(p, "Properties.Action") in _pf_lamperm_invoke_actions
}

# fn is a function of this template and no permission here lets svc invoke it.
_pf_lamperm_missing(fn, svc) if {
	fn in resources_of_type("AWS::Lambda::Function")
	not _pf_lamperm_unreadable
	not _pf_lamperm_grants(fn, svc)
}
