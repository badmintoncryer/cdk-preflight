package cdk_preflight

import rego.v1

# Evaluation.PendingDurationSeconds / RecoveryDurationSeconds: "Must be a multiple of
# IntervalSeconds. 0 changes state immediately." (registry schema prose; the schema types both as
# plain integers). Judged only when both values are literal numbers.
_pf_cwaem_keys := ["PendingDurationSeconds", "RecoveryDurationSeconds"]

violation contains make_diag_full("pf-cloudwatch-alert-evaluation-multiple", "ERROR", name,
	sprintf("Properties.Rule.TelemetryRule.Evaluation.%s", [key]),
	sprintf("%s %v is not a multiple of IntervalSeconds %v; CloudWatch rejects the alert", [key, d, i]),
	"Set the duration to a multiple of IntervalSeconds (0 changes state immediately)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudwatch-alert-evaluation.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alert")
	i := _pf_tonum(_pf_lit(name, "Properties.Rule.TelemetryRule.Evaluation.IntervalSeconds"))
	i > 0
	some key in _pf_cwaem_keys
	d := _pf_tonum(_pf_lit(name, sprintf("Properties.Rule.TelemetryRule.Evaluation.%s", [key])))
	d % i != 0
}
