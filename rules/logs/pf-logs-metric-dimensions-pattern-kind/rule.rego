package cdk_preflight

import rego.v1

# A dimension value is a field selector ($.field / $field), and only a JSON
# pattern ({ ... }) or a space-delimited pattern ([ ... ]) has fields. A term,
# an empty pattern or a %regex% has none, so PutMetricFilter rejects any
# Dimensions with it (api probe 2026-12-09: 'ERROR', '' and '%ERROR%').
# A pattern with leading whitespace before '{' is parsed as a term and fails
# with a different message ("Invalid character(s) in term '{'"), so the pattern
# is trimmed before the kind is read and that case stays quiet here.
_pf_lgmdpk_structured(p) if startswith(trim_space(p), "{")

_pf_lgmdpk_structured(p) if startswith(trim_space(p), "[")

violation contains make_diag_full("pf-logs-metric-dimensions-pattern-kind", "ERROR", name,
	sprintf("Properties.MetricTransformations.%d.Dimensions", [item.index]),
	sprintf("The filter pattern '%s' is neither a JSON pattern ({ ... }) nor a space-delimited pattern ([ ... ]), so it has no fields for the dimensions to read; PutMetricFilter fails with \"The specified filter pattern does not support dimensions\"", [p]),
	"Use a JSON or space-delimited filter pattern that extracts the dimension fields, or drop the Dimensions",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntaxForMetricFilters.html") if {
	some name in resources_of_type("AWS::Logs::MetricFilter")
	p := _pf_lit(name, "Properties.FilterPattern")
	is_string(p)
	not _pf_lgmdpk_structured(p)
	some item in flatten_list(name, "Properties.MetricTransformations")
	is_object(item.value)
	dims := object.get(item.value, "Dimensions", null)
	is_array(dims)
	_pf_unconditional_items(dims)
	count(dims) > 0
}
