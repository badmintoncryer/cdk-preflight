package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cloudwatch-insight-rule-filters-max", "ERROR", name,
	"Properties.RuleBody",
	sprintf("Contribution.Filters has %d entries; PutInsightRule fails with \"RULE_BODY_COMPLEXITY: A RuleBody must have no more than 4 Filters in the Contribution.\"", [n]),
	"Keep Contribution.Filters to 4 entries; split the rule in two if you need more conditions (the limit cannot be raised)",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/ContributorInsights-RuleSyntax.html") if {
	some name in resources_of_type("AWS::CloudWatch::InsightRule")
	obj := _pf_cwlib_rulebody(name)
	filters := object.get(obj, ["Contribution", "Filters"], null)
	is_array(filters)
	n := count(filters)
	n > 4
}
