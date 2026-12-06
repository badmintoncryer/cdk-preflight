package cdk_preflight

import rego.v1

# An IoT rule's Lambda action invokes the function through its resource-based
# policy, and CreateTopicRule does not check that the policy lets iot.amazonaws.com
# in. A Lambda action on a function of this template, with no
# AWS::Lambda::Permission here for that principal, deploys and then every matching
# message fails to reach the function. WARN: the permission can be added outside
# this template, which the template cannot show.
violation contains make_diag_full("pf-iot-rule-lambda-permission", "WARN", name,
	sprintf("Properties.TopicRulePayload.Actions.%d.Lambda.FunctionArn", [i]),
	sprintf("The Lambda action calls function '%s', and no AWS::Lambda::Permission in this template lets iot.amazonaws.com invoke it; every message this rule matches fails to reach the function", [fn]),
	sprintf("Add an AWS::Lambda::Permission with FunctionName %s, Action lambda:InvokeFunction, Principal iot.amazonaws.com and SourceArn the rule's ARN", [fn]),
	"https://docs.aws.amazon.com/iot/latest/developerguide/lambda-rule-action.html") if {
	some name in resources_of_type("AWS::IoT::TopicRule")
	props := input.resources[name].properties
	is_object(props)
	acts := object.get(object.get(props, "TopicRulePayload", {}), "Actions", null)
	is_array(acts)
	some i, a in acts
	is_object(a)
	is_object(object.get(a, "Lambda", null))
	fn := _pf_lamperm_fn(resolve(name, sprintf("Properties.TopicRulePayload.Actions.%d.Lambda.FunctionArn", [i])))
	_pf_lamperm_missing(fn, "iot.amazonaws.com")
}
