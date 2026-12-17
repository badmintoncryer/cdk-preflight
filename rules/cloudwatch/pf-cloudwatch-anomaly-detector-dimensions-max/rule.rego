package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cloudwatch-anomaly-detector-dimensions-max", "ERROR", name,
	"Properties.SingleMetricAnomalyDetector.Dimensions",
	sprintf("SingleMetricAnomalyDetector.Dimensions has %d entries; the stack fails with \"Property validation failure: [Number of items for property {/SingleMetricAnomalyDetector/Dimensions} is greater than maximum allowed items {30}]\"", [n]),
	"Keep at most 30 dimensions; a CloudWatch metric cannot carry more, so the detector would never match one",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_SingleMetricAnomalyDetector.html") if {
	some name in resources_of_type("AWS::CloudWatch::AnomalyDetector")
	_pf_countable_list(name, "Properties.SingleMetricAnomalyDetector.Dimensions")
	n := count(flatten_list(name, "Properties.SingleMetricAnomalyDetector.Dimensions"))
	n > 30
}
