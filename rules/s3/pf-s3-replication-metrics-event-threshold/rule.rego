package cdk_preflight

import rego.v1

# S3 ties Metrics.EventThreshold to Replication Time Control. With
# ReplicationTime Enabled the threshold is required (whatever Metrics.Status
# says); with no ReplicationTime at all it is rejected. The remaining cells
# (ReplicationTime Disabled) are left alone: the API accepts some and rejects
# others, and none of them was deployed.
_pf_s3rmt_fix := "Set Metrics.EventThreshold (Minutes: 15) together with ReplicationTime, and drop it when ReplicationTime is not used"

_pf_s3rmt_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-metrics.html"

_pf_s3rmt_dest(name) := [[rule.index, d] |
	some rule in flatten_list(name, "Properties.ReplicationConfiguration.Rules")
	is_object(rule.value)
	d := _pf_oval(rule.value, "Destination")
	is_object(d)
]

violation contains make_diag_full("pf-s3-replication-metrics-event-threshold", "ERROR", name,
	sprintf("Properties.ReplicationConfiguration.Rules.%d.Destination.Metrics", [e[0]]),
	"ReplicationTime is Enabled but Metrics has no EventThreshold; S3 rejects it with \"ReplicationMetrics must contain an event threshold\"",
	_pf_s3rmt_fix, _pf_s3rmt_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some e in _pf_s3rmt_dest(name)
	rt := _pf_oval(e[1], "ReplicationTime")
	is_object(rt)
	object.get(rt, "Status", null) == "Enabled"
	m := _pf_oval(e[1], "Metrics")
	is_object(m)
	object.get(m, "EventThreshold", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-s3-replication-metrics-event-threshold", "ERROR", name,
	sprintf("Properties.ReplicationConfiguration.Rules.%d.Destination.Metrics.EventThreshold", [e[0]]),
	"Metrics sets EventThreshold but the destination has no ReplicationTime; S3 rejects it with \"Metrics cannot contain an event threshold when ReplicationTime is not specified or Disabled\"",
	_pf_s3rmt_fix, _pf_s3rmt_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some e in _pf_s3rmt_dest(name)
	object.get(e[1], "ReplicationTime", "__pf_absent") == "__pf_absent"
	m := _pf_oval(e[1], "Metrics")
	is_object(m)
	_ := _pf_oval(m, "EventThreshold")
}
