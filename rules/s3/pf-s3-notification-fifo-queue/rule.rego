package cdk_preflight

import rego.v1

_pf_s3nfq_fix := "Point the notification at a standard SQS queue"

_pf_s3nfq_url := "https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketNotificationConfiguration.html"

violation contains make_diag_full("pf-s3-notification-fifo-queue", "ERROR", name,
	sprintf("Properties.NotificationConfiguration.QueueConfigurations.%d.Queue", [c.index]),
	sprintf("'%v' is a FIFO queue; S3 event notifications only support standard queues", [arn]),
	_pf_s3nfq_fix, _pf_s3nfq_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in flatten_list(name, "Properties.NotificationConfiguration.QueueConfigurations")
	is_object(c.value)
	arn := _pf_s3lib_lit(object.get(c.value, "Queue", null))
	endswith(arn, ".fifo")
}

# The same queue defined in this template and wired with Fn::GetAtt / Ref:
# only a literal FifoQueue true judges it (a Ref to a parameter stays unknown).
violation contains make_diag_full("pf-s3-notification-fifo-queue", "ERROR", name,
	sprintf("Properties.NotificationConfiguration.QueueConfigurations.%d.Queue", [c.index]),
	sprintf("queue '%v' has FifoQueue true; S3 event notifications only support standard queues", [q]),
	_pf_s3nfq_fix, _pf_s3nfq_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in flatten_list(name, "Properties.NotificationConfiguration.QueueConfigurations")
	is_object(c.value)
	q := _pf_s3nfq_res(object.get(c.value, "Queue", null))
	q in resources_of_type("AWS::SQS::Queue")
	_pf_lit(q, "Properties.FifoQueue") in {true, "true"}
}

# The logical id of a template resource the value references: a Ref resolves
# to the id itself, an Fn::GetAtt is a marker that carries it in __ref.
_pf_s3nfq_res(v) := v if {
	is_string(v)
	input.resources[v]
}

_pf_s3nfq_res(v) := r if {
	is_object(v)
	r := _pf_oval(v, "__ref")
	is_string(r)
	input.resources[r]
}
