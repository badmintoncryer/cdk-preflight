package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-logs-field-index-fields-empty", "ERROR", name,
	sprintf("Properties.FieldIndexPolicies.%d.Fields", [item.index]),
	"The field index policy has an empty Fields list; PutIndexPolicy fails with \"Policy document should contain at least 1 field.\"",
	"List the fields to index, or drop the policy",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatchLogs-Field-Indexing.html") if {
	some name in resources_of_type("AWS::Logs::LogGroup")
	some item in flatten_list(name, "Properties.FieldIndexPolicies")
	is_object(item.value)
	fields := object.get(item.value, "Fields", null)
	is_array(fields)
	count(fields) == 0
}
