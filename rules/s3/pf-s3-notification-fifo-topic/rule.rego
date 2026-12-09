package cdk_preflight

import rego.v1

_pf_s3nft_fix := "Point the notification at a standard SNS topic"

_pf_s3nft_url := "https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketNotificationConfiguration.html"

violation contains make_diag_full("pf-s3-notification-fifo-topic", "ERROR", name,
	sprintf("Properties.NotificationConfiguration.TopicConfigurations.%d.Topic", [c.index]),
	sprintf("'%v' is a FIFO topic; S3 event notifications only support standard topics", [arn]),
	_pf_s3nft_fix, _pf_s3nft_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in flatten_list(name, "Properties.NotificationConfiguration.TopicConfigurations")
	is_object(c.value)
	arn := _pf_s3lib_lit(object.get(c.value, "Topic", null))
	endswith(arn, ".fifo")
}

# The same topic defined in this template and wired with Fn::GetAtt / Ref:
# only a literal FifoTopic true judges it (a Ref to a parameter stays unknown).
violation contains make_diag_full("pf-s3-notification-fifo-topic", "ERROR", name,
	sprintf("Properties.NotificationConfiguration.TopicConfigurations.%d.Topic", [c.index]),
	sprintf("topic '%v' has FifoTopic true; S3 event notifications only support standard topics", [q]),
	_pf_s3nft_fix, _pf_s3nft_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in flatten_list(name, "Properties.NotificationConfiguration.TopicConfigurations")
	is_object(c.value)
	q := _pf_s3nft_res(object.get(c.value, "Topic", null))
	q in resources_of_type("AWS::SNS::Topic")
	_pf_lit(q, "Properties.FifoTopic") in {true, "true"}
}

# The logical id of a template resource the value references: a Ref resolves
# to the id itself, an Fn::GetAtt is a marker that carries it in __ref.
_pf_s3nft_res(v) := v if {
	is_string(v)
	input.resources[v]
}

_pf_s3nft_res(v) := r if {
	is_object(v)
	r := _pf_oval(v, "__ref")
	is_string(r)
	input.resources[r]
}
