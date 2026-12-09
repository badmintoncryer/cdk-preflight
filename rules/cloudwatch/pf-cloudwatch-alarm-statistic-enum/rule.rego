package cdk_preflight

import rego.v1

# Statistic is the API enum of the five basic statistics, matched case-sensitively
# ("average", "Avg" and "p90" are rejected; percentiles go in ExtendedStatistic).
# The empty string is left alone: whether CloudFormation sends it or drops it
# has not been measured.
_pf_cwstatenum_values := {"SampleCount", "Average", "Sum", "Minimum", "Maximum"}

violation contains make_diag_full("pf-cloudwatch-alarm-statistic-enum", "ERROR", name, "Properties.Statistic",
	sprintf("Statistic %v is not a value the service accepts; PutMetricAlarm rejects it", [v]),
	"Use SampleCount, Average, Sum, Minimum or Maximum (exact case), or put a percentile in ExtendedStatistic",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	v := _pf_lit(name, "Properties.Statistic")
	is_string(v)
	v != ""
	not v in _pf_cwstatenum_values
}
