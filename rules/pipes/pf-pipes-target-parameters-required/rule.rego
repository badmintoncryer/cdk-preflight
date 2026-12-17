package cdk_preflight

import rego.v1

# Some targets cannot be called without their TargetParameters block:
# CreatePipe fails with "TargetParameters.<Block> Missing required target
# parameter." for a FIFO SQS queue, a Kinesis stream, a Batch job queue, an
# ECS cluster, a Redshift cluster and a Timestream table, and a FIFO queue's
# SqsQueueParameters must carry MessageGroupId ("MessageGroupId is required
# for FIFO (first-in-first-out) queues."). Measured 2026-12-17,
# pipes:CreatePipe, us-east-1; a SageMaker pipeline, a standard queue, Lambda
# and CloudWatch Logs targets were created without a block. The target is
# read from a literal ARN or from the type of the resource it references
# (rules/_lib/pipes.rego).
_pf_pipetpr_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-pipes-pipe-pipetargetparameters.html"

_pf_pipetpr_required := {
	"kinesis": "KinesisStreamParameters",
	"batch": "BatchJobParameters",
	"ecs": "EcsTaskParameters",
	"redshift": "RedshiftDataParameters",
	"timestream": "TimestreamParameters",
}

_pf_pipetpr_block(name) := block if {
	block := _pf_pipetpr_required[_pf_pipeslib_service(name, "Target")]
}

_pf_pipetpr_block(name) := "SqsQueueParameters" if {
	_pf_pipeslib_service(name, "Target") == "sqs"
	_pf_pipeslib_fifo(name, "Target")
}

# A plain object as written: not an intrinsic marker (__conditional,
# __dynamic, ...) whose keys say nothing about the blocks inside.
_pf_pipetpr_plain(o) if {
	is_object(o)
	count([k | some k, _ in o; startswith(k, "__")]) == 0
}

_pf_pipetpr_params(name) := tp if {
	props := input.resources[name].properties
	is_object(props)
	tp := object.get(props, "TargetParameters", {})
	_pf_pipetpr_plain(tp)
}

violation contains make_diag_full("pf-pipes-target-parameters-required", "ERROR", name,
	"Properties.TargetParameters",
	sprintf("A %s target needs TargetParameters.%s; CreatePipe fails with \"TargetParameters.%s Missing required target parameter.\"", [svc, block, block]),
	sprintf("Add TargetParameters.%s", [block]),
	_pf_pipetpr_url) if {
	some name in resources_of_type("AWS::Pipes::Pipe")
	block := _pf_pipetpr_block(name)
	svc := _pf_pipeslib_service(name, "Target")
	tp := _pf_pipetpr_params(name)
	object.get(tp, block, "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-pipes-target-parameters-required", "ERROR", name,
	"Properties.TargetParameters.SqsQueueParameters.MessageGroupId",
	"The target is a FIFO queue but SqsQueueParameters has no MessageGroupId; CreatePipe fails with \"MessageGroupId is required for FIFO (first-in-first-out) queues.\"",
	"Set SqsQueueParameters.MessageGroupId (a constant or a $. JSON path)",
	_pf_pipetpr_url) if {
	some name in resources_of_type("AWS::Pipes::Pipe")
	_pf_pipetpr_block(name) == "SqsQueueParameters"
	tp := _pf_pipetpr_params(name)
	sqp := object.get(tp, "SqsQueueParameters", null)
	_pf_pipetpr_plain(sqp)
	object.get(sqp, "MessageGroupId", "__pf_absent") == "__pf_absent"
}
