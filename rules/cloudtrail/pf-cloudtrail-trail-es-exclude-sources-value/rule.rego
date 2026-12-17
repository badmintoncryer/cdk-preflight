package cdk_preflight

import rego.v1

# severity は WARN。値の集合はドキュメントの「現在は kms.amazonaws.com と rdsdata.amazonaws.com」で閉じている。
# AWS が除外できるソースを足すと誤検出になるので、デプロイは止めずに警告に留める。
_pf_ctexval_known := {"kms.amazonaws.com", "rdsdata.amazonaws.com"}

violation contains make_diag_full("pf-cloudtrail-trail-es-exclude-sources-value", "WARN", name,
	"Properties.EventSelectors.ExcludeManagementEventSources",
	sprintf("event selector %v excludes '%v'; CloudTrail can only exclude kms.amazonaws.com and rdsdata.amazonaws.com (\"One or more ExcludeManagementEventSources values are invalid.\")", [i, v]),
	"Keep only kms.amazonaws.com and rdsdata.amazonaws.com in ExcludeManagementEventSources. To drop other management events, use AdvancedEventSelectors with an eventSource NotEquals condition instead of EventSelectors",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudtrail-trail-eventselector.html") if {
	some name in resources_of_type("AWS::CloudTrail::Trail")
	some i, es in _pf_ctlib_event_selectors(name)
	some v in _pf_ctlib_list(es, "ExcludeManagementEventSources")
	is_string(v)
	not input.resources[v]
	not v in _pf_ctexval_known
}
