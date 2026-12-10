package cdk_preflight

import rego.v1

# Ref of an AWS::SQS::Queue returns the queue URL, not its ARN. SNS takes the queue ARN
# both as the endpoint of an sqs subscription and as the dead-letter queue of any
# subscription, so a Ref there fails Subscribe. The raw document tells the two apart:
# Ref is {"__kind": "resource"}, Fn::GetAtt Queue.Arn is {"__kind": "getatt:Arn"}
# (resolve() returns the logical id for both).
_pf_snsqr_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sqs-queue.html#aws-resource-sqs-queue-return-values"

_pf_snsqr_fix := "Use Fn::GetAtt <Queue>.Arn: Ref of an AWS::SQS::Queue is the queue URL, and SNS takes the queue ARN"

_pf_snsqr_sub contains [name, "Properties", sub] if {
	some name in resources_of_type("AWS::SNS::Subscription")
	sub := input.resources[name].properties
	is_object(sub)
}

_pf_snsqr_sub contains [name, sprintf("Properties.Subscription.%d", [i]), sub] if {
	some name in resources_of_type("AWS::SNS::Topic")
	subs := object.get(input.resources[name], ["properties", "Subscription"], null)
	is_array(subs)
	some i, sub in subs
	is_object(sub)
}

_pf_snsqr_queue(v) := q if {
	is_object(v)
	v.__kind == "resource"
	q := v.__ref
	q in resources_of_type("AWS::SQS::Queue")
}

violation contains make_diag_full("pf-sns-subscription-queue-ref", "ERROR", name,
	sprintf("%s.Endpoint", [path]),
	sprintf("the sqs endpoint is Ref %s, which is the queue URL; Subscribe fails with \"Invalid parameter: SQS endpoint ARN\"", [q]),
	_pf_snsqr_fix, _pf_snsqr_url) if {
	some [name, path, sub] in _pf_snsqr_sub
	_pf_lit(name, sprintf("%s.Protocol", [path])) == "sqs"
	q := _pf_snsqr_queue(object.get(sub, "Endpoint", null))
}

violation contains make_diag_full("pf-sns-subscription-queue-ref", "ERROR", name,
	sprintf("%s.RedrivePolicy.deadLetterTargetArn", [path]),
	sprintf("deadLetterTargetArn is Ref %s, which is the queue URL; Subscribe fails with \"Invalid parameter: Attributes Reason: RedrivePolicy: deadLetterTargetArn is an invalid arn\"", [q]),
	_pf_snsqr_fix, _pf_snsqr_url) if {
	some [name, path, sub] in _pf_snsqr_sub
	pol := object.get(sub, "RedrivePolicy", null)
	is_object(pol)
	q := _pf_snsqr_queue(object.get(pol, "deadLetterTargetArn", null))
}
