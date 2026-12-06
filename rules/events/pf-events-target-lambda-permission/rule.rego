package cdk_preflight

import rego.v1

# EventBridge invokes a Lambda target through the function's resource-based policy,
# and PutTargets does not check that one exists. A rule whose target is a function
# of this template, with no AWS::Lambda::Permission here letting
# events.amazonaws.com invoke it, deploys and then every matching event fails to
# reach the function. WARN: the permission can be added outside this template
# (another stack, the console), which the template cannot show.
violation contains make_diag_full("pf-events-target-lambda-permission", "WARN", name,
	sprintf("Properties.Targets.%d.Arn", [i]),
	sprintf("Target '%s' is function '%s', and no AWS::Lambda::Permission in this template lets events.amazonaws.com invoke it; every event this rule matches fails to reach the function", [object.get(t, "Id", "<target>"), fn]),
	sprintf("Add an AWS::Lambda::Permission with FunctionName %s, Action lambda:InvokeFunction, Principal events.amazonaws.com and SourceArn this rule's ARN", [fn]),
	"https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html#eb-lambda-permissions") if {
	some name in resources_of_type("AWS::Events::Rule")
	props := input.resources[name].properties
	is_object(props)
	ts := object.get(props, "Targets", null)
	is_array(ts)
	some i, t in ts
	is_object(t)
	fn := _pf_lamperm_fn(resolve(name, sprintf("Properties.Targets.%d.Arn", [i])))
	_pf_lamperm_missing(fn, "events.amazonaws.com")
}
