package cdk_preflight

import rego.v1

# Since October 2025 a function URL with AuthType NONE needs two statements in the
# function's resource-based policy: lambda:InvokeFunctionUrl and
# lambda:InvokeFunction. A URL created with only the first deploys and then answers
# every request with 403 Forbidden. Judged when the URL targets an unqualified
# function of this template and no AWS::Lambda::Permission here grants
# lambda:InvokeFunction on that function to anyone. WARN: the statement can be
# added outside this template, which the template cannot show.
violation contains make_diag_full("pf-lambda-url-none-invoke-function-permission", "WARN", name,
	"Properties.TargetFunctionArn",
	sprintf("The function URL has AuthType NONE, and no AWS::Lambda::Permission in this template grants lambda:InvokeFunction on function '%s'; every request to the URL gets 403 Forbidden", [fn]),
	sprintf("Add an AWS::Lambda::Permission with FunctionName %s, Action lambda:InvokeFunction, Principal * and InvokedViaFunctionUrl true, next to the lambda:InvokeFunctionUrl one", [fn]),
	"https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html") if {
	some name in resources_of_type("AWS::Lambda::Url")
	_pf_lit(name, "Properties.AuthType") == "NONE"
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "Qualifier", "__pf_absent") == "__pf_absent"
	fn := _pf_lamperm_fn(resolve(name, "Properties.TargetFunctionArn"))
	not _pf_lamperm_unreadable
	not _pf_lurlnone_invoke_any(fn)
}

# Any principal: a NONE URL is called anonymously, so only "*" works, but a
# permission for some other principal on this function means the author is
# managing invoke rights and the rule stays quiet.
_pf_lurlnone_invoke_any(fn) if {
	some p in resources_of_type("AWS::Lambda::Permission")
	_pf_lamperm_ref(resolve(p, "Properties.FunctionName")) == fn
	_pf_lit(p, "Properties.Action") in _pf_lamperm_invoke_actions
}
