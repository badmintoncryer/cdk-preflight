package cdk_preflight

import rego.v1

# Shared helpers for the EventBridge Pipes rules (rules/pipes/pf-pipes-*).
# Loaded ahead of every rule (BUNDLED_LIBS); never emits diagnostics.
#
# A pipe names its source, target and enrichment by ARN. In a template that
# ARN is either a literal (often a Fn::Sub over AWS::AccountId, which the
# engine flattens) or a Ref / Fn::GetAtt to a resource of the same template.
# CreatePipe decides by the ARN's service, so the rules need the service in
# both cases: the third field of a literal ARN, "smk" for a self-managed Kafka
# smk:// URI, or the service of the referenced resource type.

_pf_pipeslib_ref_types := {
	"AWS::SQS::Queue": "sqs",
	"AWS::SNS::Topic": "sns",
	"AWS::Kinesis::Stream": "kinesis",
	"AWS::DynamoDB::Table": "dynamodb",
	"AWS::Lambda::Function": "lambda",
	"AWS::StepFunctions::StateMachine": "states",
	"AWS::Events::EventBus": "events",
	"AWS::KinesisFirehose::DeliveryStream": "firehose",
	"AWS::Logs::LogGroup": "logs",
	"AWS::MSK::Cluster": "kafka",
	"AWS::AmazonMQ::Broker": "mq",
	"AWS::Batch::JobQueue": "batch",
	"AWS::ECS::Cluster": "ecs",
	"AWS::Redshift::Cluster": "redshift",
	"AWS::Timestream::Table": "timestream",
}

# The literal string at Properties.<key> (never a logical id).
_pf_pipeslib_literal(name, key) := v if {
	v := _pf_lit(name, sprintf("Properties.%s", [key]))
	is_string(v)
}

# Logical id of the in-template resource Properties.<key> points at:
# resolve() turns a Ref into the logical id, and the raw document keeps
# Fn::GetAtt as a marker carrying __ref.
_pf_pipeslib_ref(name, key) := id if {
	id := resolve(name, sprintf("Properties.%s", [key]))
	is_string(id)
	input.resources[id]
}

_pf_pipeslib_ref(name, key) := id if {
	props := input.resources[name].properties
	is_object(props)
	v := object.get(props, key, null)
	is_object(v)
	id := _pf_oval(v, "__ref")
	is_string(id)
	input.resources[id]
}

_pf_pipeslib_service(name, key) := svc if {
	arn := _pf_pipeslib_literal(name, key)
	startswith(arn, "arn:")
	parts := split(arn, ":")
	count(parts) > 2
	svc := parts[2]
}

_pf_pipeslib_service(name, key) := "smk" if {
	startswith(_pf_pipeslib_literal(name, key), "smk://")
}

_pf_pipeslib_service(name, key) := svc if {
	id := _pf_pipeslib_ref(name, key)
	some type, svc in _pf_pipeslib_ref_types
	id in resources_of_type(type)
}

# The endpoint is a FIFO queue or topic: a literal ARN ending in .fifo, or a
# referenced queue / topic declared FIFO (the flag or a .fifo name).
_pf_pipeslib_fifo_flag := {"AWS::SQS::Queue": "FifoQueue", "AWS::SNS::Topic": "FifoTopic"}

_pf_pipeslib_fifo_name := {"AWS::SQS::Queue": "QueueName", "AWS::SNS::Topic": "TopicName"}

_pf_pipeslib_fifo(name, key) if {
	arn := _pf_pipeslib_literal(name, key)
	startswith(arn, "arn:")
	endswith(arn, ".fifo")
}

_pf_pipeslib_fifo(name, key) if {
	id := _pf_pipeslib_ref(name, key)
	some type, prop in _pf_pipeslib_fifo_flag
	id in resources_of_type(type)
	_pf_lit(id, sprintf("Properties.%s", [prop])) in {true, "true"}
}

_pf_pipeslib_fifo(name, key) if {
	id := _pf_pipeslib_ref(name, key)
	some type, prop in _pf_pipeslib_fifo_name
	id in resources_of_type(type)
	n := _pf_lit(id, sprintf("Properties.%s", [prop]))
	is_string(n)
	endswith(n, ".fifo")
}
