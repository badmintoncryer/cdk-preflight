package cdk_preflight

import rego.v1

# Condition.ThresholdField: "Required when ThresholdMode is FIELD_VALUE." (registry schema prose).

# The raw properties object at path, when it is a literal object (not an intrinsic marker).
_pf_cwatf_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_cwatf_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_cwatf_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-cloudwatch-alert-threshold-field", "ERROR", name,
	"Properties.Rule.TelemetryRule.Condition.ThresholdField",
	"Condition.ThresholdMode is FIELD_VALUE but ThresholdField is not set; the alert has no result field to compare",
	"Set ThresholdField to the result field to compare, or use ThresholdMode COUNT_OF_RESULTS",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudwatch-alert-condition.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alert")
	_pf_lit(name, "Properties.Rule.TelemetryRule.Condition.ThresholdMode") == "FIELD_VALUE"
	o := _pf_cwatf_raw(name, ["Rule", "TelemetryRule", "Condition"])
	_pf_cwatf_absent(o, "ThresholdField")
}
