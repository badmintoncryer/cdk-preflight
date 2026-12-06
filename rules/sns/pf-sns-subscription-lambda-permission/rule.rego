package cdk_preflight

import rego.v1

# SNS delivers to a lambda subscription through the function's resource-based
# policy, and Subscribe does not check that one exists. A subscription to a function
# of this template, with no AWS::Lambda::Permission here letting sns.amazonaws.com
# invoke it, deploys and then every message fails to reach the function. WARN: the
# permission can be added outside this template, which the template cannot show.
_pf_snslp_msg(fn) := sprintf("The lambda subscription delivers to function '%s', and no AWS::Lambda::Permission in this template lets sns.amazonaws.com invoke it; every message fails to reach the function", [fn])

_pf_snslp_fix(fn) := sprintf("Add an AWS::Lambda::Permission with FunctionName %s, Action lambda:InvokeFunction, Principal sns.amazonaws.com and SourceArn the topic's ARN", [fn])

_pf_snslp_url := "https://docs.aws.amazon.com/sns/latest/dg/sns-lambda-as-subscriber.html"

violation contains make_diag_full("pf-sns-subscription-lambda-permission", "WARN", name,
	"Properties.Endpoint", _pf_snslp_msg(fn), _pf_snslp_fix(fn), _pf_snslp_url) if {
	some name in resources_of_type("AWS::SNS::Subscription")
	_pf_lit(name, "Properties.Protocol") == "lambda"
	fn := _pf_lamperm_fn(resolve(name, "Properties.Endpoint"))
	_pf_lamperm_missing(fn, "sns.amazonaws.com")
}

violation contains make_diag_full("pf-sns-subscription-lambda-permission", "WARN", name,
	sprintf("Properties.Subscription.%d.Endpoint", [i]), _pf_snslp_msg(fn), _pf_snslp_fix(fn), _pf_snslp_url) if {
	some name in resources_of_type("AWS::SNS::Topic")
	props := input.resources[name].properties
	is_object(props)
	subs := object.get(props, "Subscription", null)
	is_array(subs)
	some i, s in subs
	is_object(s)
	_pf_lit(name, sprintf("Properties.Subscription.%d.Protocol", [i])) == "lambda"
	fn := _pf_lamperm_fn(resolve(name, sprintf("Properties.Subscription.%d.Endpoint", [i])))
	_pf_lamperm_missing(fn, "sns.amazonaws.com")
}
