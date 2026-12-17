package cdk_preflight

import rego.v1

# Measured 2026-12-17 us-east-1 with PutMetricStream for json, opentelemetry0.7
# and opentelemetry1.0: the five basic statistics (always streamed), P-capital
# percentiles and p0 / p100 are refused for every format; the OpenTelemetry
# formats also refuse everything but a lowercase percentile (tm99, IQM,
# TM(10%:90%), PR(:100)). Statistics the shared grammar already refuses are
# left to pf-cloudwatch-metric-stream-additional-statistic.
_pf_cwmsf_formats := {"json", "opentelemetry0.7", "opentelemetry1.0"}

_pf_cwmsf_bad(st, _) if st in {"SampleCount", "Average", "Sum", "Minimum", "Maximum"}

_pf_cwmsf_bad(st, _) if regex.match(`^P[0-9]`, st)

_pf_cwmsf_bad(st, _) if regex.match(`^p(0|100)(\.0*)?$`, st)

_pf_cwmsf_bad(st, fmt) if {
	startswith(fmt, "opentelemetry")
	not regex.match(`^p[0-9]`, st)
}

violation contains make_diag_full("pf-cloudwatch-metric-stream-statistic-format", "ERROR", name,
	sprintf("Properties.StatisticsConfigurations.%d.AdditionalStatistics", [i]),
	sprintf("AdditionalStatistics contains '%s', which a %s stream does not take; PutMetricStream fails with \"Unsupported statistic %s for selected OutputFormat\"", [st, fmt, st]),
	"Drop the basic statistics (they are always streamed) and use percentiles between p0 and p100 exclusive (p99, p99.9); trimmed and other extended statistics need OutputFormat json",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-metric-streams-statistics.html") if {
	some name in resources_of_type("AWS::CloudWatch::MetricStream")
	fmt := _pf_lit(name, "Properties.OutputFormat")
	fmt in _pf_cwmsf_formats
	some item in flatten_list(name, "Properties.StatisticsConfigurations")
	i := item.index
	cfg := item.value
	is_object(cfg)
	stats := object.get(cfg, "AdditionalStatistics", null)
	is_array(stats)
	some st in stats
	is_string(st)
	_pf_cwlib_stat_ok(st)
	_pf_cwmsf_bad(st, fmt)
}
