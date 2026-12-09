package cdk_preflight

import rego.v1

# The API pattern is [^:*$]* over the whole name. The registry pattern
# (^((?![:*$])[\x00-\x7F]){1,255}) has no end anchor, so it only checks the
# first character and the engine lets "pf:errors" through.
violation contains make_diag_full("pf-logs-metric-name-charset", "ERROR", name,
	sprintf("Properties.MetricTransformations.%d.MetricName", [item.index]),
	sprintf("MetricName '%s' contains ':', '*' or '$'; PutMetricFilter fails with \"Member must satisfy regular expression pattern: [^:*$]*\"", [v]),
	"Remove ':', '*' and '$' from the metric name",
	"https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_MetricTransformation.html") if {
	some name in resources_of_type("AWS::Logs::MetricFilter")
	some item in flatten_list(name, "Properties.MetricTransformations")
	v := _pf_lit(name, sprintf("Properties.MetricTransformations.%d.MetricName", [item.index]))
	is_string(v)
	regex.match(`[:*$]`, v)
}
