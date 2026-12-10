package cdk_preflight

import rego.v1

# A subscription to a FIFO topic needs a FIFO dead-letter queue ("must use a FIFO queue
# as DLQ for a FIFO Subscription to a FIFO Topic"). The reverse is not checked: a
# standard topic with a FIFO dead-letter queue subscribes (measured 2026-12-09 with
# Subscribe). Judged only when both the topic and the queue are in the template and
# their FIFO settings are literals (or FifoQueue is omitted).
_pf_snsdf_fifo_topic(t) if {
	t in resources_of_type("AWS::SNS::Topic")
	_pf_lit(t, "Properties.FifoTopic") in {true, "true"}
}

_pf_snsdf_std_queue(q) if {
	props := input.resources[q].properties
	is_object(props)
	object.get(props, "FifoQueue", "__pf_absent") == "__pf_absent"
}

_pf_snsdf_std_queue(q) if _pf_lit(q, "Properties.FifoQueue") in {false, "false"}

violation contains make_diag_full("pf-sns-subscription-dlq-fifo", "ERROR", name,
	"Properties.RedrivePolicy.deadLetterTargetArn",
	sprintf("the subscription is to FIFO topic %s but its dead-letter queue %s is a standard queue; Subscribe fails with \"Invalid parameter: Attributes Reason: RedrivePolicy: must use a FIFO queue as DLQ for a FIFO Subscription to a FIFO Topic.\"", [topic, q]),
	"Point deadLetterTargetArn at a FIFO queue (FifoQueue: true)",
	"https://docs.aws.amazon.com/sns/latest/dg/sns-dead-letter-queues.html") if {
	some name in resources_of_type("AWS::SNS::Subscription")
	topic := resolve(name, "Properties.TopicArn")
	is_string(topic)
	_pf_snsdf_fifo_topic(topic)
	v := object.get(input.resources[name], ["properties", "RedrivePolicy", "deadLetterTargetArn"], null)
	is_object(v)
	v.__kind == "getatt:Arn"
	q := v.__ref
	q in resources_of_type("AWS::SQS::Queue")
	_pf_snsdf_std_queue(q)
}
