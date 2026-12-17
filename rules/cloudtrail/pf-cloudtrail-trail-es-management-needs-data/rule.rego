package cdk_preflight

import rego.v1

# DataResources が書かれていないか、空の配列
_pf_ctesdata_empty(es) if object.get(es, "DataResources", "__pf_absent") == "__pf_absent"

_pf_ctesdata_empty(es) if object.get(es, "DataResources", null) == []

violation contains make_diag_full("pf-cloudtrail-trail-es-management-needs-data", "ERROR", name,
	"Properties.EventSelectors.DataResources",
	sprintf("event selector %v sets IncludeManagementEvents to false and has no DataResources, so it selects nothing; PutEventSelectors rejects it with \"When includeManagementEvents is false, DataResources must not be empty\"", [i]),
	"Add the DataResources the selector should log (for example Type AWS::S3::Object with the bucket ARN followed by a slash), set IncludeManagementEvents to true, or remove the selector",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudtrail-trail-eventselector.html") if {
	some name in resources_of_type("AWS::CloudTrail::Trail")
	some i, es in _pf_ctlib_event_selectors(name)
	is_object(es)
	object.get(es, "IncludeManagementEvents", null) == false
	_pf_ctesdata_empty(es)
}
