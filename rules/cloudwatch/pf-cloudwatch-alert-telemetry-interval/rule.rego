package cdk_preflight

import rego.v1

# Evaluation.IntervalSeconds: "Valid values: 30, 60, 120, 300, 600, 900, 1800, 3600." (registry
# schema prose; the schema has no enum, so the engine accepts any integer).
_pf_cwati_valid := {30, 60, 120, 300, 600, 900, 1800, 3600}

violation contains make_diag_full("pf-cloudwatch-alert-telemetry-interval", "ERROR", name,
	"Properties.Rule.TelemetryRule.Evaluation.IntervalSeconds",
	sprintf("IntervalSeconds %v is not one of 30, 60, 120, 300, 600, 900, 1800, 3600; CloudWatch rejects the alert", [i]),
	"Use one of the supported evaluation intervals: 30, 60, 120, 300, 600, 900, 1800 or 3600 seconds",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudwatch-alert-evaluation.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alert")
	i := _pf_tonum(_pf_lit(name, "Properties.Rule.TelemetryRule.Evaluation.IntervalSeconds"))
	not i in _pf_cwati_valid
}
