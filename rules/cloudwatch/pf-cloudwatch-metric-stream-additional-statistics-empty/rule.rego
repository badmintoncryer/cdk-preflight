package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cloudwatch-metric-stream-additional-statistics-empty", "ERROR", name,
	sprintf("Properties.StatisticsConfigurations.%d.AdditionalStatistics", [i]),
	"AdditionalStatistics is an empty list; PutMetricStream fails with \"AdditionalStatistics less than 1\"",
	"List at least one statistic (for example p99), or drop the StatisticsConfigurations entry",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_MetricStreamStatisticsConfiguration.html") if {
	some name in resources_of_type("AWS::CloudWatch::MetricStream")
	some item in flatten_list(name, "Properties.StatisticsConfigurations")
	i := item.index
	cfg := item.value
	is_object(cfg)
	stats := object.get(cfg, "AdditionalStatistics", null)
	is_array(stats)
	count(stats) == 0
}
