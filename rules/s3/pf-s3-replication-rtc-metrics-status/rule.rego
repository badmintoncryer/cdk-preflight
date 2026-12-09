package cdk_preflight

import rego.v1

# Replication Time Control reports through replication metrics, so S3 rejects
# ReplicationTime Enabled next to Metrics Disabled. The opposite pair
# (ReplicationTime Disabled, Metrics Enabled) is accepted without a threshold,
# so only this direction is checked.
_pf_s3rms_fix := "Set Metrics.Status to Enabled while ReplicationTime is Enabled"

_pf_s3rms_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-replicationtime.html"

violation contains make_diag_full("pf-s3-replication-rtc-metrics-status", "ERROR", name,
	sprintf("Properties.ReplicationConfiguration.Rules.%d.Destination.Metrics.Status", [rule.index]),
	"ReplicationTime is Enabled but Metrics.Status is Disabled; S3 rejects it with \"ReplicationTime and ReplicationMetrics should have the same status\"",
	_pf_s3rms_fix, _pf_s3rms_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some rule in flatten_list(name, "Properties.ReplicationConfiguration.Rules")
	is_object(rule.value)
	d := _pf_oval(rule.value, "Destination")
	is_object(d)
	rt := _pf_oval(d, "ReplicationTime")
	is_object(rt)
	object.get(rt, "Status", null) == "Enabled"
	m := _pf_oval(d, "Metrics")
	is_object(m)
	object.get(m, "Status", null) == "Disabled"
}
