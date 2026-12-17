package cdk_preflight

import rego.v1

_pf_cwirr_missing(obj, k) if {
	k in {"LogFormat", "Contribution", "AggregateOn"}
	object.get(obj, k, "__pf_absent") == "__pf_absent"
}

# LogGroupARNs stands in for LogGroupNames (accepted 2026-12-17).
_pf_cwirr_missing(obj, "LogGroupNames") if {
	object.get(obj, "LogGroupNames", "__pf_absent") == "__pf_absent"
	object.get(obj, "LogGroupARNs", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-cloudwatch-insight-rule-body-required", "ERROR", name,
	"Properties.RuleBody",
	sprintf("RuleBody has no %s; PutInsightRule fails with \"INVALID_RULE_BODY: MissingKey encountered at %s in the RuleBody.\"", [k, k]),
	"Give the rule body Schema, LogGroupNames (or LogGroupARNs), LogFormat (JSON or CLF), Contribution and AggregateOn (Count, or Sum with Contribution.ValueOf)",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/ContributorInsights-RuleSyntax.html") if {
	some name in resources_of_type("AWS::CloudWatch::InsightRule")
	obj := _pf_cwlib_rulebody(name)
	some k in ["LogGroupNames", "LogFormat", "Contribution", "AggregateOn"]
	_pf_cwirr_missing(obj, k)
}
