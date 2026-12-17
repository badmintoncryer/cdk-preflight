package cdk_preflight

import rego.v1

# "SNS FIFO topics are not supported as a pipe target." A standard topic is
# accepted. Measured 2026-09-07, pipes:CreatePipe, us-east-1.
violation contains make_diag_full("pf-pipes-target-sns-fifo", "ERROR", name,
	"Properties.Target",
	sprintf("'%s' is a FIFO topic; CreatePipe rejects it because SNS FIFO is not supported as a pipe target", [arn]),
	"Use a standard SNS topic, or send to a FIFO SQS queue instead",
	"https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-target.html") if {
	some name in resources_of_type("AWS::Pipes::Pipe")
	arn := resolve(name, "Properties.Target")
	is_string(arn)
	parts := split(arn, ":")
	count(parts) > 2
	parts[2] == "sns"
	endswith(arn, ".fifo")
}

# The same topic created in the template and referenced (Ref), with FifoTopic
# or a .fifo TopicName (rules/_lib/pipes.rego reads both).
violation contains make_diag_full("pf-pipes-target-sns-fifo", "ERROR", name,
	"Properties.Target",
	sprintf("Target references '%s', a FIFO SNS topic; CreatePipe rejects it because SNS FIFO is not supported as a pipe target", [topic]),
	"Use a standard SNS topic, or send to a FIFO SQS queue instead",
	"https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-target.html") if {
	some name in resources_of_type("AWS::Pipes::Pipe")
	topic := _pf_pipeslib_ref(name, "Target")
	topic in resources_of_type("AWS::SNS::Topic")
	_pf_pipeslib_fifo(name, "Target")
}
