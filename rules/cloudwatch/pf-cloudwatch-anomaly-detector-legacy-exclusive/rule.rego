package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cloudwatch-anomaly-detector-legacy-exclusive", "ERROR", name,
	"Properties.SingleMetricAnomalyDetector",
	sprintf("The detector sets the top-level %s and SingleMetricAnomalyDetector; PutAnomalyDetector fails with \"Either single metric attributes, SingleMetricAnomalyDetector or MetricMathAnomalyDetector can be set\"", [k]),
	"Move Namespace, MetricName, Stat and Dimensions into SingleMetricAnomalyDetector and drop the top-level copies",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutAnomalyDetector.html") if {
	some name in resources_of_type("AWS::CloudWatch::AnomalyDetector")
	not _pf_cwlib_absent(name, "SingleMetricAnomalyDetector")
	some k in ["Namespace", "MetricName", "Stat"]
	not _pf_cwlib_absent(name, k)
}
