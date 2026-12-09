package cdk_preflight

import rego.v1

# TreatMissingData is a plain string in the API model, but the service accepts only
# these four values, case-sensitively ("Ignore" and "notbreaching" are rejected).
# The empty string is left alone: whether CloudFormation sends it or drops it
# has not been measured.
_pf_cwtmdenum_values := {"breaching", "notBreaching", "ignore", "missing"}

violation contains make_diag_full("pf-cloudwatch-alarm-treat-missing-data-enum", "ERROR", name, "Properties.TreatMissingData",
	sprintf("TreatMissingData %v is not a value the service accepts; PutMetricAlarm rejects it", [v]),
	"Use breaching, notBreaching, ignore or missing (exact case)",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	v := _pf_lit(name, "Properties.TreatMissingData")
	is_string(v)
	v != ""
	not v in _pf_cwtmdenum_values
}
