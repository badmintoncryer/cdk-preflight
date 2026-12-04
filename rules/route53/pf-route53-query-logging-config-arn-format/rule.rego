package cdk_preflight

import rego.v1

# CreateQueryLoggingConfig needs the log group's ARN; a log group name (or any other
# ARN) is rejected. Only a literal string is judged.
violation contains make_diag_full("pf-route53-query-logging-config-arn-format", "ERROR", name,
	"Properties.CloudWatchLogsLogGroupArn",
	sprintf("%s is not a CloudWatch Logs log group ARN (arn:<partition>:logs:<region>:<account>:log-group:<name>)", [a]),
	"Use Fn::GetAtt on the log group's Arn, or spell the full log-group ARN",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_CreateQueryLoggingConfig.html") if {
	some name in resources_of_type("AWS::Route53::QueryLoggingConfig")
	a := _pf_lit(name, "Properties.CloudWatchLogsLogGroupArn")
	is_string(a)
	not contains(a, "{")
	not regex.match(`^arn:[a-z0-9-]+:logs:[a-z0-9-]+:[0-9]{12}:log-group:`, a)
}
