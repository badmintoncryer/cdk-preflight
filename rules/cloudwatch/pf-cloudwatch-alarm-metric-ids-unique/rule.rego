package cdk_preflight

import rego.v1

# Every query in an alarm's Metrics needs its own Id; PutMetricAlarm rejects a
# repeated one with "Invalid metrics list". Only literal Ids in a list without
# Fn::If elements are compared.
violation contains make_diag_full("pf-cloudwatch-alarm-metric-ids-unique", "ERROR", name, "Properties.Metrics",
	sprintf("Metrics Id %v is used by more than one query; PutMetricAlarm rejects the alarm (Invalid metrics list)", [id]),
	"Give each metric query a different Id and refer to it by that Id in expressions",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	_pf_countable_list(name, "Properties.Metrics")
	ids := [id |
		some it in flatten_list(name, "Properties.Metrics")
		id := _pf_lit(name, sprintf("Properties.Metrics.%d.Id", [it.index]))
		is_string(id)
	]
	some id in {x | some x in ids}
	count([1 | some x in ids; x == id]) > 1
}
