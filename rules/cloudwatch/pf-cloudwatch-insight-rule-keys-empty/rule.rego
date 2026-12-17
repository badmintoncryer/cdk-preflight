package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cloudwatch-insight-rule-keys-empty", "ERROR", name,
	"Properties.RuleBody",
	"Contribution.Keys is empty; PutInsightRule fails with \"INVALID_RULE_BODY: Empty encountered at Keys in the RuleBody.\"",
	"List 1 to 4 log fields in Contribution.Keys (for example [\"$.ip\"])",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/ContributorInsights-RuleSyntax.html") if {
	some name in resources_of_type("AWS::CloudWatch::InsightRule")
	obj := _pf_cwlib_rulebody(name)
	keys := object.get(obj, ["Contribution", "Keys"], null)
	is_array(keys)
	count(keys) == 0
}
