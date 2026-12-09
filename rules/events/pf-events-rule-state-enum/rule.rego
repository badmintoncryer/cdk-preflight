package cdk_preflight

import rego.v1

# PutRule takes State from a closed set (ENABLED, DISABLED,
# ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS) and refuses anything else in
# its request model: "1 validation error detected: Value 'PAUSED' at 'state'
# failed to satisfy constraint: Member must satisfy enum value set". Measured
# 2026-12-09, events:PutRule, us-east-1, with 'PAUSED', 'enabled' (the case
# matters) and ''. The bundled engine knows the enum but reports it only as
# W3030, which does not stop synth, so this is a stopgap until it is an error.
_pf_evstate_allowed := {"ENABLED", "DISABLED", "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"}

violation contains make_diag_full("pf-events-rule-state-enum", "ERROR", name,
	"Properties.State",
	sprintf("State is '%s'; PutRule accepts only ENABLED, DISABLED or ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS (case-sensitive) and fails with \"Member must satisfy enum value set\"", [s]),
	"Set State to ENABLED, DISABLED or ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-events-rule.html") if {
	some name in resources_of_type("AWS::Events::Rule")
	s := _pf_lit(name, "Properties.State")
	is_string(s)
	not s in _pf_evstate_allowed
}
