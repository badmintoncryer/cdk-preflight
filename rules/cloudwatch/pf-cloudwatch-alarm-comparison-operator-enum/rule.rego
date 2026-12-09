package cdk_preflight

import rego.v1

# ComparisonOperator is the API enum, matched case-sensitively.
# The empty string is left alone: whether CloudFormation sends it or drops it
# has not been measured.
_pf_cwcmpenum_values := {"GreaterThanOrEqualToThreshold", "GreaterThanThreshold", "LessThanThreshold", "LessThanOrEqualToThreshold", "LessThanLowerOrGreaterThanUpperThreshold", "LessThanLowerThreshold", "GreaterThanUpperThreshold"}

violation contains make_diag_full("pf-cloudwatch-alarm-comparison-operator-enum", "ERROR", name, "Properties.ComparisonOperator",
	sprintf("ComparisonOperator %v is not a value the service accepts; PutMetricAlarm rejects it", [v]),
	"Use one of the ComparisonOperator values listed in the PutMetricAlarm reference, e.g. GreaterThanThreshold",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	v := _pf_lit(name, "Properties.ComparisonOperator")
	is_string(v)
	v != ""
	not v in _pf_cwcmpenum_values
}
