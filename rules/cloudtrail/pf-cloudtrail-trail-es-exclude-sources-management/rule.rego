package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cloudtrail-trail-es-exclude-sources-management", "ERROR", name,
	"Properties.EventSelectors.ExcludeManagementEventSources",
	sprintf("event selector %v excludes management event sources %v while IncludeManagementEvents is false; PutEventSelectors rejects it with \"When includeManagementEvents is false, ExcludeManagementEventSources must be empty\"", [i, srcs]),
	"Remove ExcludeManagementEventSources from this selector, or set IncludeManagementEvents to true if the trail should log the other management events",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudtrail-trail-eventselector.html") if {
	some name in resources_of_type("AWS::CloudTrail::Trail")
	some i, es in _pf_ctlib_event_selectors(name)
	is_object(es)
	object.get(es, "IncludeManagementEvents", null) == false
	srcs := object.get(es, "ExcludeManagementEventSources", null)
	is_array(srcs)
	count(srcs) > 0
}
