package cdk_preflight

import rego.v1

# The same check runs for a metric filter's EmitSystemFieldDimensions and a
# subscription filter's EmitSystemFields (api probe 2026-12-09, both ->
# "The provided system fields are invalid. The supported system fields are -
# [@aws.region, @aws.account, @source.log]"). The names are case-sensitive
# (@AWS.region is rejected).
_pf_lgesf_allowed := {"@aws.region", "@aws.account", "@source.log"}

_pf_lgesf_msg(prop, v) := sprintf("%s contains '%s'; the service rejects it with \"The provided system fields are invalid. The supported system fields are - [@aws.region, @aws.account, @source.log]\"", [prop, v])

_pf_lgesf_fix := "Use only @aws.region, @aws.account and @source.log"

_pf_lgesf_url := "https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricFilter.html"

violation contains make_diag_full("pf-logs-emit-system-fields-enum", "ERROR", name,
	sprintf("Properties.EmitSystemFieldDimensions.%d", [item.index]),
	_pf_lgesf_msg("EmitSystemFieldDimensions", v),
	_pf_lgesf_fix, _pf_lgesf_url) if {
	some name in resources_of_type("AWS::Logs::MetricFilter")
	some item in flatten_list(name, "Properties.EmitSystemFieldDimensions")
	v := _pf_lit(name, sprintf("Properties.EmitSystemFieldDimensions.%d", [item.index]))
	is_string(v)
	not v in _pf_lgesf_allowed
}

violation contains make_diag_full("pf-logs-emit-system-fields-enum", "ERROR", name,
	sprintf("Properties.EmitSystemFields.%d", [item.index]),
	_pf_lgesf_msg("EmitSystemFields", v),
	_pf_lgesf_fix, _pf_lgesf_url) if {
	some name in resources_of_type("AWS::Logs::SubscriptionFilter")
	some item in flatten_list(name, "Properties.EmitSystemFields")
	v := _pf_lit(name, sprintf("Properties.EmitSystemFields.%d", [item.index]))
	is_string(v)
	not v in _pf_lgesf_allowed
}
