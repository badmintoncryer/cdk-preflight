package cdk_preflight

import rego.v1

# Condition: "Specify at least one of WarningThreshold and CriticalThreshold." (registry schema
# prose; the schema makes neither required).

# The raw properties object at path, when it is a literal object (not an intrinsic marker).
_pf_cwact_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_cwact_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_cwact_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-cloudwatch-alert-condition-threshold", "ERROR", name,
	"Properties.Rule.TelemetryRule.Condition",
	"the alert condition sets neither WarningThreshold nor CriticalThreshold; the alert has nothing to compare against",
	"Set WarningThreshold, CriticalThreshold, or both",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudwatch-alert-condition.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alert")
	o := _pf_cwact_raw(name, ["Rule", "TelemetryRule", "Condition"])
	_pf_cwact_absent(o, "WarningThreshold")
	_pf_cwact_absent(o, "CriticalThreshold")
}
