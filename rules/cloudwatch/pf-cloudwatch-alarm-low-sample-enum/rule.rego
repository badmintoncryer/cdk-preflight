package cdk_preflight

import rego.v1

# EvaluateLowSampleCountPercentile is a plain string in the API model, but the service
# accepts only "evaluate" and "ignore", case-sensitively.
# The empty string is left alone: whether CloudFormation sends it or drops it
# has not been measured.
_pf_cwlsenum_values := {"evaluate", "ignore"}

violation contains make_diag_full("pf-cloudwatch-alarm-low-sample-enum", "ERROR", name, "Properties.EvaluateLowSampleCountPercentile",
	sprintf("EvaluateLowSampleCountPercentile %v is not a value the service accepts; PutMetricAlarm rejects it", [v]),
	"Use evaluate or ignore (lower case)",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	v := _pf_lit(name, "Properties.EvaluateLowSampleCountPercentile")
	is_string(v)
	v != ""
	not v in _pf_cwlsenum_values
}
