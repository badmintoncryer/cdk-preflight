package cdk_preflight

import rego.v1

# CreateLogGroup reserves the aws/ prefix in any letter case (api probe
# 2026-12-09: aws/, AWS/ and Aws/ rejected; /aws/... and awscdkpf-x accepted).
# The registry pattern for LogGroupName allows it.
violation contains make_diag_full("pf-logs-log-group-name-aws-prefix", "ERROR", name,
	"Properties.LogGroupName",
	sprintf("LogGroupName '%s' starts with aws/; CreateLogGroup fails with \"Log groups starting with AWS/ are reserved for AWS.\"", [v]),
	"Choose a name that does not start with aws/ (a leading slash, as in /aws/..., is allowed)",
	"https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CreateLogGroup.html") if {
	some name in resources_of_type("AWS::Logs::LogGroup")
	v := _pf_lit(name, "Properties.LogGroupName")
	is_string(v)
	startswith(lower(v), "aws/")
}
