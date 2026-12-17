package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cloudwatch-anomaly-detector-excluded-ranges-max", "ERROR", name,
	"Properties.Configuration.ExcludedTimeRanges",
	sprintf("Configuration.ExcludedTimeRanges has %d entries; PutAnomalyDetector accepts 10 and fails on 11 with \"Input has invalid parameter.\"", [n]),
	"Keep at most 10 excluded time ranges; merge adjacent ranges into one",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_AnomalyDetectorConfiguration.html") if {
	some name in resources_of_type("AWS::CloudWatch::AnomalyDetector")
	_pf_countable_list(name, "Properties.Configuration.ExcludedTimeRanges")
	n := count(flatten_list(name, "Properties.Configuration.ExcludedTimeRanges"))
	n > 10
}
