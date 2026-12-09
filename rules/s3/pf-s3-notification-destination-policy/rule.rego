package cdk_preflight

import rego.v1

_pf_s3ndp_fix := "Add a resource policy that lets s3.amazonaws.com send to the destination (AWS::SQS::QueuePolicy, AWS::SNS::TopicPolicy or AWS::Lambda::Permission)"

_pf_s3ndp_url := "https://docs.aws.amazon.com/AmazonS3/latest/userguide/grant-destinations-permissions-to-s3.html"

# S3 checks at PutBucketNotificationConfiguration that the destination lets it
# send. Only the decidable case is judged: the destination is a queue, topic or
# function defined in this template, and no resource in the template could
# attach a policy to it at all. What the policy says is not judged.
#
# Covered (the rule stays silent) when the template has a policy resource of
# the destination's kind whose target is not provably another resource of this
# template (a reference to the destination, a literal name or ARN, a Ref to a
# parameter), or when a custom resource or nested stack could attach one: its
# properties mention the destination's logical id, or the destination has a
# literal name that the custom resource could use. A bucket without DependsOn on
# the policy is not a failure: four deploys (queue x2, topic, function) without
# it reached CREATE_COMPLETE (2026-12-09 us-east-1).
_pf_s3ndp_kinds := {
	"QueueConfigurations": {"prop": "Queue", "type": "AWS::SQS::Queue", "name": "QueueName"},
	"TopicConfigurations": {"prop": "Topic", "type": "AWS::SNS::Topic", "name": "TopicName"},
	"LambdaConfigurations": {"prop": "Function", "type": "AWS::Lambda::Function", "name": "FunctionName"},
}

# Policy resources of each kind and the property that names their targets.
_pf_s3ndp_policies := {
	"AWS::SQS::Queue": [["AWS::SQS::QueuePolicy", "Properties.Queues", true], ["AWS::SQS::QueueInlinePolicy", "Properties.Queue", false]],
	"AWS::SNS::Topic": [["AWS::SNS::TopicPolicy", "Properties.Topics", true], ["AWS::SNS::TopicInlinePolicy", "Properties.TopicArn", false]],
	"AWS::Lambda::Function": [["AWS::Lambda::Permission", "Properties.FunctionName", false]],
}

violation contains make_diag_full("pf-s3-notification-destination-policy", "ERROR", name,
	sprintf("Properties.NotificationConfiguration.%v.%d.%v", [c.k, c.i, kind.prop]),
	sprintf("%v '%v' has no resource policy in this template, so S3 cannot validate the destination", [kind.type, d]),
	_pf_s3ndp_fix, _pf_s3ndp_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_s3lib_notifs(name)
	kind := _pf_s3ndp_kinds[c.k]
	d := _pf_s3ndp_res(object.get(c.v, kind.prop, null))
	d in resources_of_type(kind.type)
	not _pf_s3ndp_covered(d, kind)
}

_pf_s3ndp_covered(d, kind) if {
	some pol in _pf_s3ndp_policies[kind.type]
	some p in resources_of_type(pol[0])
	_pf_s3ndp_may_target(p, pol[1], pol[2], d, kind.type)
}

_pf_s3ndp_covered(d, kind) if {
	some r in _pf_s3ndp_opaque
	contains(json.marshal(object.get(input.resources[r], "properties", {})), d)
}

_pf_s3ndp_covered(d, kind) if {
	count(_pf_s3ndp_opaque) > 0
	props := input.resources[d].properties
	object.get(props, kind.name, "__pf_absent") != "__pf_absent"
}

# Resources that run code or another template during the deploy.
_pf_s3ndp_opaque contains r if {
	some r, res in input.resources
	_pf_s3ndp_opaque_type(object.get(res, "resourceType", "__pf_absent"))
}

_pf_s3ndp_opaque_type(t) if startswith(t, "Custom::")

_pf_s3ndp_opaque_type(t) if t in {"AWS::CloudFormation::CustomResource", "AWS::CloudFormation::Stack"}

_pf_s3ndp_opaque_type(t) if startswith(t, "AWS::Serverless::")

# A list of targets: the policy may target d unless every element is a
# reference to another resource of d's type.
_pf_s3ndp_may_target(p, path, true, d, t) if {
	not _pf_countable_list(p, path)
}

_pf_s3ndp_may_target(p, path, true, d, t) if {
	some it in flatten_list(p, path)
	not _pf_s3ndp_other(it.value, d, t)
}

_pf_s3ndp_may_target(p, path, false, d, t) if {
	not _pf_s3ndp_other(object.get(input.resources[p].properties, split(path, ".")[1], null), d, t)
}

_pf_s3ndp_other(v, d, t) if {
	r := _pf_s3ndp_res(v)
	r != d
	r in resources_of_type(t)
}

# The logical id of a template resource the value references: a Ref resolves
# to the id itself, an Fn::GetAtt is a marker that carries it in __ref.
_pf_s3ndp_res(v) := v if {
	is_string(v)
	input.resources[v]
}

_pf_s3ndp_res(v) := r if {
	is_object(v)
	r := _pf_oval(v, "__ref")
	is_string(r)
	input.resources[r]
}
