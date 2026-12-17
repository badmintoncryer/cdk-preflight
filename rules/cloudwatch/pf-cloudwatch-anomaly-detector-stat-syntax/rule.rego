package cdk_preflight

import rego.v1

# The CloudFormation handler checks Stat against its own pattern before it
# calls PutAnomalyDetector, and that pattern is narrower than the API's
# (measured 2026-12-17 us-east-1: p99.999, accepted by the API, and P90 both
# rolled back with "Property validation failure: [Value for property
# {/SingleMetricAnomalyDetector/Stat} does not match pattern {...}]"). The
# rule uses the handler's pattern as printed, not the shared grammar.
_pf_cwads_re := `^(Minimum|Maximum|Sum|Average|SampleCount|(p|tm)[0-9]{1,2}|(p|tm)[0-9]{1,2}\.[0-9]{1,2}|(p|tm)100)$`

violation contains make_diag_full("pf-cloudwatch-anomaly-detector-stat-syntax", "ERROR", name,
	"Properties.SingleMetricAnomalyDetector.Stat",
	sprintf("Stat '%s' is outside the pattern CloudFormation allows for an anomaly detector; the stack fails with \"Property validation failure\"", [st]),
	"Use SampleCount, Average, Sum, Minimum, Maximum, a percentile (p90, p99.9) or a trimmed mean (tm90); CloudFormation refuses IQM, TM(...) and three-decimal percentiles here even though the API takes them",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutAnomalyDetector.html") if {
	some name in resources_of_type("AWS::CloudWatch::AnomalyDetector")
	st := resolve(name, "Properties.SingleMetricAnomalyDetector.Stat")
	is_string(st)
	not input.resources[st]
	not regex.match(_pf_cwads_re, st)
}
