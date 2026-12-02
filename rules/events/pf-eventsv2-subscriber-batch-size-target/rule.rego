package cdk_preflight

import rego.v1

# BatchConfiguration.MaxBatchSize has a per-target maximum (schema prose): 10 for SQS
# and SNS, 100 for Lambda and Step Functions, 500 for Kinesis Data Streams and Firehose.
# The engine knows only the overall 1-500. The target's service is read from a literal
# ARN, or from the type of the in-template resource that Ref / Fn::GetAtt names; any
# other target (event buses, API destinations, aws-sdk integrations) is not judged.
_pf_evsb_max := {"sqs": 10, "sns": 10, "lambda": 100, "states": 100, "kinesis": 500, "firehose": 500}

_pf_evsb_type_svc := {
	"AWS::SQS::Queue": "sqs",
	"AWS::SNS::Topic": "sns",
	"AWS::Lambda::Function": "lambda",
	"AWS::StepFunctions::StateMachine": "states",
	"AWS::Kinesis::Stream": "kinesis",
	"AWS::KinesisFirehose::DeliveryStream": "firehose",
}

_pf_evsb_svc(name) := svc if {
	a := _pf_lit(name, "Properties.InvokeConfiguration.TargetArn")
	parts := split(a, ":")
	count(parts) > 5
	parts[0] == "arn"
	svc := parts[2]
	_pf_evsb_max[svc]
}

_pf_evsb_svc(name) := svc if {
	raw := object.get(input.resources[name], ["properties", "InvokeConfiguration", "TargetArn"], null)
	id := _pf_evsb_ref(raw)
	svc := _pf_evsb_type_svc[input.resources[id].resourceType]
}

_pf_evsb_ref(raw) := id if {
	id := object.get(raw, "__ref", null)
	is_string(id)
}

_pf_evsb_ref(raw) := id if {
	g := object.get(raw, "__getatt", null)
	is_string(g)
	id := split(g, ".")[0]
}

violation contains make_diag_full("pf-eventsv2-subscriber-batch-size-target", "ERROR", name,
	"Properties.BatchConfiguration.MaxBatchSize",
	sprintf("MaxBatchSize %v is above %d, the most a %s target takes in one batch", [n, mx, svc]),
	sprintf("Use MaxBatchSize %d or less for this target", [mx]),
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-eventsv2-subscriber-batchconfiguration.html") if {
	some name in resources_of_type("AWS::EventsV2::Subscriber")
	svc := _pf_evsb_svc(name)
	mx := _pf_evsb_max[svc]
	n := _pf_num(name, "Properties.BatchConfiguration.MaxBatchSize")
	n > mx
}
