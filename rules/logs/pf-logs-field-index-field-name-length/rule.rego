package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-logs-field-index-field-name-length", "ERROR", name,
	sprintf("Properties.FieldIndexPolicies.%d.Fields", [item.index]),
	sprintf("The indexed field name '%s...' is %d characters; PutIndexPolicy fails with \"Policy document should not contain field name(s) longer than 100 characters.\"", [substring(f, 0, 40), count(f)]),
	"Index a field whose name is at most 100 characters",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatchLogs-Field-Indexing.html") if {
	some name in resources_of_type("AWS::Logs::LogGroup")
	some item in flatten_list(name, "Properties.FieldIndexPolicies")
	is_object(item.value)
	fields := object.get(item.value, "Fields", null)
	is_array(fields)
	some f in fields
	is_string(f)
	not input.resources[f]
	count(f) > 100
}
