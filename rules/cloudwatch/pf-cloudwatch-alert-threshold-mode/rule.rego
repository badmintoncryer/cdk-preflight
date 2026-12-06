package cdk_preflight

import rego.v1

# Condition.ThresholdMode is optional in the registry schema, but CreateAlert rejects a condition
# that sets WarningThreshold or CriticalThreshold without it ("thresholds defined without a
# thresholdMode", measured 2026-12-06).

# The raw properties object at path, when it is a literal object (not an intrinsic marker).
_pf_cwatm_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_cwatm_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_cwatm_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

_pf_cwatm_has_threshold(o) if _pf_cwatm_present(o, "WarningThreshold")

_pf_cwatm_has_threshold(o) if _pf_cwatm_present(o, "CriticalThreshold")

violation contains make_diag_full("pf-cloudwatch-alert-threshold-mode", "ERROR", name,
	"Properties.Rule.TelemetryRule.Condition.ThresholdMode",
	"the alert condition sets a threshold but no ThresholdMode; CloudWatch does not know what the threshold is compared with",
	"Set ThresholdMode to COUNT_OF_RESULTS, or to FIELD_VALUE together with ThresholdField",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudwatch-alert-condition.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alert")
	o := _pf_cwatm_raw(name, ["Rule", "TelemetryRule", "Condition"])
	_pf_cwatm_has_threshold(o)
	_pf_cwatm_absent(o, "ThresholdMode")
}
