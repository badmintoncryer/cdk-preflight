package cdk_preflight

import rego.v1

# A metric value that reads a field ($.latency, $size) needs a pattern with
# fields: a JSON pattern ({ ... }) or a space-delimited one ([ ... ]). With a
# term, an empty pattern or a %regex% PutMetricFilter rejects it (api probe
# 2026-12-09: 'ERROR' and '' with $.latency). A static number is accepted.
_pf_lgmvsp_structured(p) if startswith(trim_space(p), "{")

_pf_lgmvsp_structured(p) if startswith(trim_space(p), "[")

violation contains make_diag_full("pf-logs-metric-value-static-pattern", "ERROR", name,
	sprintf("Properties.MetricTransformations.%d.MetricValue", [item.index]),
	sprintf("MetricValue '%s' reads a field, but the filter pattern '%s' is neither a JSON pattern ({ ... }) nor a space-delimited pattern ([ ... ]); PutMetricFilter fails with \"The specified filter pattern requires metric values to be static numbers\"", [v, p]),
	"Publish a static number (for example \"1\"), or use a JSON or space-delimited pattern that extracts the field",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntaxForMetricFilters.html") if {
	some name in resources_of_type("AWS::Logs::MetricFilter")
	p := _pf_lit(name, "Properties.FilterPattern")
	is_string(p)
	not _pf_lgmvsp_structured(p)
	some item in flatten_list(name, "Properties.MetricTransformations")
	v := _pf_lit(name, sprintf("Properties.MetricTransformations.%d.MetricValue", [item.index]))
	is_string(v)
	startswith(v, "$")
}
