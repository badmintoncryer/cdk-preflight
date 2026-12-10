package cdk_preflight

import rego.v1

# PutIndexPolicy runs only on Standard log groups (api probe 2026-12-09: both
# INFREQUENT_ACCESS and DELIVERY -> "This operation is only supported on the
# Standard log class."). Through CloudFormation the handler reports it as
# "The specified log group does not exist." (bench 2026-12-09), which names
# neither the class nor the policy. The class is read only as a literal.
violation contains make_diag_full("pf-logs-field-index-standard-class", "ERROR", name,
	"Properties.FieldIndexPolicies",
	sprintf("The log group class is %s, and field index policies are only supported on the Standard log class; PutIndexPolicy fails with \"This operation is only supported on the Standard log class.\" (CloudFormation reports it as \"The specified log group does not exist.\")", [cls]),
	"Drop FieldIndexPolicies, or use LogGroupClass STANDARD",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatchLogs-Field-Indexing.html") if {
	some name in resources_of_type("AWS::Logs::LogGroup")
	cls := _pf_lit(name, "Properties.LogGroupClass")
	cls in {"INFREQUENT_ACCESS", "DELIVERY"}
	some _ in flatten_list(name, "Properties.FieldIndexPolicies")
}
