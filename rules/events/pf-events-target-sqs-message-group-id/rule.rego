package cdk_preflight

import rego.v1

# SqsParameters.MessageGroupId is capped at 100 characters by the PutTargets
# request model ("Member must have length less than or equal to 100"), not the
# 128 that SQS itself allows for a message group id. Measured 2026-12-09,
# events:PutTargets, us-east-1: 128 and 129 characters are refused, the
# bundled engine is silent on both.
violation contains make_diag_full("pf-events-target-sqs-message-group-id", "ERROR", name,
	path,
	sprintf("Target '%s' MessageGroupId is %d characters; PutTargets accepts at most 100 (\"Member must have length less than or equal to 100\")", [tid, count(g)]),
	"Shorten the message group id to 100 characters or fewer",
	"https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_SqsParameters.html") if {
	some name in resources_of_type("AWS::Events::Rule")
	some t in flatten_list(name, "Properties.Targets")
	is_object(t.value)
	path := sprintf("Properties.Targets.%d.SqsParameters.MessageGroupId", [t.index])
	g := _pf_lit(name, path)
	is_string(g)
	count(g) > 100
	tid := object.get(t.value, "Id", "<target>")
}
