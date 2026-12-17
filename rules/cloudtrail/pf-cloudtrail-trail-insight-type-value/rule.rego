package cdk_preflight

import rego.v1

# InsightType は API モデルの列挙（ApiCallRateInsight | ApiErrorRateInsight）。CloudFormation のスキーマは
# ただの文字列なので、エンジンは何も言わない。
_pf_ctinsty_known := {"ApiCallRateInsight", "ApiErrorRateInsight"}

violation contains make_diag_full("pf-cloudtrail-trail-insight-type-value", "ERROR", name,
	"Properties.InsightSelectors.InsightType",
	sprintf("InsightType '%v' is not an Insights type; PutInsightSelectors rejects it with \"The provided value is not a valid Insights type\"", [v]),
	"Use ApiCallRateInsight or ApiErrorRateInsight (the spelling is case-sensitive); add one InsightSelectors entry per type to enable both",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudtrail-trail-insightselector.html") if {
	some name in resources_of_type("AWS::CloudTrail::Trail")
	some s in _pf_ctlib_insight_selectors(name)
	v := object.get(s, "InsightType", null)
	is_string(v)
	not input.resources[v]
	not v in _pf_ctinsty_known
}
