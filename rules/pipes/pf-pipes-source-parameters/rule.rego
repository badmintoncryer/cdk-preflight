package cdk_preflight

import rego.v1

# CreatePipe checks the SourceParameters block against the source ARN's
# service ("Invalid source parameter provided for source") and demands the
# matching block for stream sources ("SourceParameters.KinesisStreamParameters
# Missing required parameter."). Measured 2026-09-07, pipes:CreatePipe,
# us-east-1. SelfManagedKafkaParameters has no entry here: its source is an
# smk:// URI rather than an ARN.
_pf_pipesrc_block_service := {
	"KinesisStreamParameters": "kinesis",
	"DynamoDBStreamParameters": "dynamodb",
	"SqsQueueParameters": "sqs",
	"ManagedStreamingKafkaParameters": "kafka",
	"ActiveMQBrokerParameters": "mq",
	"RabbitMQBrokerParameters": "mq",
}

# These sources need their block: stream sources carry a mandatory
# StartingPosition (measured for kinesis and dynamodb 2026-09-07), and an MSK
# cluster or a self-managed Kafka smk:// URI needs its own block too
# ("SourceParameters.ManagedStreamingKafkaParameters Missing required
# parameter.", measured 2026-12-17, pipes:CreatePipe, us-east-1). The source
# is read from a literal ARN or from the type of the resource it references
# (rules/_lib/pipes.rego).
_pf_pipesrc_required := {
	"kinesis": "KinesisStreamParameters",
	"dynamodb": "DynamoDBStreamParameters",
	"kafka": "ManagedStreamingKafkaParameters",
	"smk": "SelfManagedKafkaParameters",
}

violation contains make_diag_full("pf-pipes-source-parameters", "ERROR", name,
	sprintf("Properties.SourceParameters.%s", [block]),
	sprintf("%s only applies to a %s source but the pipe reads from %s; CreatePipe fails with \"Invalid source parameter provided for source\"", [block, want, svc]),
	sprintf("Remove %s, or point Source at a %s resource", [block, want]),
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-pipes-pipe-pipesourceparameters.html") if {
	some name in resources_of_type("AWS::Pipes::Pipe")
	sp := input.resources[name].properties.SourceParameters
	is_object(sp)
	some block, want in _pf_pipesrc_block_service
	object.get(sp, block, "__pf_absent") != "__pf_absent"
	svc := _pf_pipeslib_service(name, "Source")
	svc != want
}

violation contains make_diag_full("pf-pipes-source-parameters", "ERROR", name,
	sprintf("Properties.SourceParameters.%s", [block]),
	sprintf("A %s source needs %s (StartingPosition for a stream, TopicName for Kafka); CreatePipe fails with \"SourceParameters.%s Missing required parameter.\"", [svc, block, block]),
	sprintf("Add SourceParameters.%s", [block]),
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-pipes-pipe-pipesourceparameters.html") if {
	some name in resources_of_type("AWS::Pipes::Pipe")
	svc := _pf_pipeslib_service(name, "Source")
	block := _pf_pipesrc_required[svc]
	sp := object.get(input.resources[name].properties, "SourceParameters", {})
	object.get(sp, block, "__pf_absent") == "__pf_absent"
}

# An Amazon MQ broker takes either broker block: "MQBrokerParameters Missing
# required parameter. One of ActiveMQBrokerParameters or
# RabbitMQBrokerParameters is required for mq source." (measured 2026-12-17,
# pipes:CreatePipe, us-east-1).
violation contains make_diag_full("pf-pipes-source-parameters", "ERROR", name,
	"Properties.SourceParameters",
	"An Amazon MQ broker source needs ActiveMQBrokerParameters or RabbitMQBrokerParameters (QueueName and Credentials); CreatePipe fails with \"One of ActiveMQBrokerParameters or RabbitMQBrokerParameters is required for mq source.\"",
	"Add SourceParameters.ActiveMQBrokerParameters or SourceParameters.RabbitMQBrokerParameters, matching the broker engine",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-pipes-pipe-pipesourceparameters.html") if {
	some name in resources_of_type("AWS::Pipes::Pipe")
	_pf_pipeslib_service(name, "Source") == "mq"
	sp := object.get(input.resources[name].properties, "SourceParameters", {})
	object.get(sp, "ActiveMQBrokerParameters", "__pf_absent") == "__pf_absent"
	object.get(sp, "RabbitMQBrokerParameters", "__pf_absent") == "__pf_absent"
}
