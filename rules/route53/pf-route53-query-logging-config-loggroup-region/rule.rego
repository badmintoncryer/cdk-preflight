package cdk_preflight

import rego.v1

# The standalone AWS::Route53::QueryLoggingConfig takes the same log group as the
# HostedZone's QueryLoggingConfig (pf-route53-hostedzone-querylogging-loggroup-region):
# Route 53 only writes query logs to a log group in us-east-1. Only a literal ARN in the
# commercial partition is judged; a reference is unknown until deploy.
violation contains make_diag_full("pf-route53-query-logging-config-loggroup-region", "ERROR", name,
	"Properties.CloudWatchLogsLogGroupArn",
	sprintf("the query logging log group is in %s; Route 53 only writes query logs to a log group in us-east-1", [rg]),
	"Create the log group in us-east-1 and point the query logging configuration at it",
	"https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/query-logs.html") if {
	some name in resources_of_type("AWS::Route53::QueryLoggingConfig")
	a := _pf_lit(name, "Properties.CloudWatchLogsLogGroupArn")
	is_string(a)
	parts := split(a, ":")
	count(parts) > 5
	parts[0] == "arn"
	parts[1] == "aws"
	parts[2] == "logs"
	rg := parts[3]
	regex.match(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`, rg)
	rg != "us-east-1"
}
