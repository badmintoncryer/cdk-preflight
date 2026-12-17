package cdk_preflight

import rego.v1

# The pattern is the one PutInsightRule prints in its own error.
violation contains make_diag_full("pf-cloudwatch-insight-rule-name", "ERROR", name,
	"Properties.RuleName",
	sprintf("RuleName '%s' does not match [A-Za-z0-9][A-Za-z0-9-_.]{0,126}[A-Za-z0-9]; PutInsightRule fails with \"INVALID_RULE_NAME\"", [rn]),
	"Use 2 to 128 letters, digits, '-', '_' or '.', starting and ending with a letter or digit",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutInsightRule.html") if {
	some name in resources_of_type("AWS::CloudWatch::InsightRule")
	rn := _pf_lit(name, "Properties.RuleName")
	is_string(rn)
	not regex.match(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}[A-Za-z0-9]$`, rn)
}
