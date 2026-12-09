package cdk_preflight

import rego.v1

# Unit (on the alarm, and on each MetricStat of a metric-math alarm) is the
# API's StandardUnit enum, matched case-sensitively ("percent" is rejected).
# The list is kept in step with the SDK model by test/list-refresh.test.ts.
# The empty string is left alone: whether CloudFormation sends it or drops it
# has not been measured.
_pf_cwunitenum_units := {
	"Seconds",
	"Microseconds",
	"Milliseconds",
	"Bytes",
	"Kilobytes",
	"Megabytes",
	"Gigabytes",
	"Terabytes",
	"Bits",
	"Kilobits",
	"Megabits",
	"Gigabits",
	"Terabits",
	"Percent",
	"Count",
	"Bytes/Second",
	"Kilobytes/Second",
	"Megabytes/Second",
	"Gigabytes/Second",
	"Terabytes/Second",
	"Bits/Second",
	"Kilobits/Second",
	"Megabits/Second",
	"Gigabits/Second",
	"Terabits/Second",
	"Count/Second",
	"None",
}

_pf_cwunitenum_fix := "Use a StandardUnit value with its exact case, e.g. Percent, Count, Bytes or Count/Second"

_pf_cwunitenum_url := "https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html"

violation contains make_diag_full("pf-cloudwatch-alarm-unit-enum", "ERROR", name, "Properties.Unit",
	sprintf("Unit %v is not a CloudWatch StandardUnit value; PutMetricAlarm rejects it", [v]),
	_pf_cwunitenum_fix, _pf_cwunitenum_url) if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	v := _pf_lit(name, "Properties.Unit")
	is_string(v)
	v != ""
	not v in _pf_cwunitenum_units
}

violation contains make_diag_full("pf-cloudwatch-alarm-unit-enum", "ERROR", name, path,
	sprintf("Metrics[%d].MetricStat.Unit %v is not a CloudWatch StandardUnit value; PutMetricAlarm rejects it", [it.index, v]),
	_pf_cwunitenum_fix, _pf_cwunitenum_url) if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	some it in flatten_list(name, "Properties.Metrics")
	path := sprintf("Properties.Metrics.%d.MetricStat.Unit", [it.index])
	v := _pf_lit(name, path)
	is_string(v)
	v != ""
	not v in _pf_cwunitenum_units
}
