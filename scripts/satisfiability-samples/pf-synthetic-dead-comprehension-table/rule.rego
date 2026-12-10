package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: same shape, but the destination must also
# name an SNS topic, contradicting the table type.
_pf_syn_kinds := {"QueueConfigurations": {"prop": "QueueArn", "type": "AWS::SQS::Queue"}}

_pf_syn_notifs(name) := [{"k": k, "v": c.value} |
	some k in ["QueueConfigurations"]
	some c in flatten_list(name, concat("", ["Properties.NotificationConfiguration.", k]))
	is_object(c.value)
]

violation contains make_diag_full("pf-synthetic-dead-comprehension-table", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_syn_notifs(name)
	kind := _pf_syn_kinds[c.k]
	d := object.get(c.v, kind.prop, null)
	d in resources_of_type(kind.type)
	d in resources_of_type("AWS::SNS::Topic")
}
