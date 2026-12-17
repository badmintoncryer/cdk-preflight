package cdk_preflight

import rego.v1

# ponytail: PutMetricStream only says "Invalid Name". The rule names the
# characters measured on 2026-12-17 (us-east-1) rather than closing the set:
# '.', ' ', '@', ':' and '/' were refused; letters, digits, '-' and '_' passed.
_pf_cwmsn_bad := {".", " ", "@", ":", "/"}

violation contains make_diag_full("pf-cloudwatch-metric-stream-name", "ERROR", name,
	"Properties.Name",
	sprintf("Metric stream Name '%s' contains '%s'; PutMetricStream fails with \"Invalid Name\"", [n, c]),
	"Use letters, digits, '-' and '_' in the stream name, or leave Name out and let CloudFormation generate one",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricStream.html") if {
	some name in resources_of_type("AWS::CloudWatch::MetricStream")
	n := _pf_lit(name, "Properties.Name")
	is_string(n)
	some c in _pf_cwmsn_bad
	contains(n, c)
}
