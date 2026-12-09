package cdk_preflight

import rego.v1

# An EC2 action (arn:aws:automate:<region>:ec2:...) needs an alarm on one EC2
# metric. With two or more queries in Metrics - a metric-math expression, or a
# second MetricStat - PutMetricAlarm rejects it ("EC2 actions are not available
# for Metric Math monitors"), in any of the three action lists. A single
# MetricStat query is accepted. Counted only on a literal list without Fn::If.
violation contains make_diag_full("pf-cloudwatch-alarm-ec2-action-metric-math", "ERROR", name, sprintf("Properties.%s", [key]),
	sprintf("%s has an EC2 action but the alarm has %d metric queries; PutMetricAlarm rejects it (EC2 actions are not available for Metric Math monitors)", [key, n]),
	"Alarm on the single EC2 metric (MetricName/Namespace/Dimensions or one MetricStat query), or use an SNS/Lambda action instead",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/UsingAlarmActions.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	_pf_countable_list(name, "Properties.Metrics")
	n := count(flatten_list(name, "Properties.Metrics"))
	n > 1
	some key in _pf_cwlib_action_keys
	some item in flatten_list(name, sprintf("Properties.%s", [key]))
	parts := _pf_cwlib_arn(item.value)
	parts[2] == "automate"
	parts[4] == "ec2"
}
