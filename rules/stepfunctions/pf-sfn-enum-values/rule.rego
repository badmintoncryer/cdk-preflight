package cdk_preflight

import rego.v1

# StateMachineType, LoggingConfiguration.Level and EncryptionConfiguration.Type
# are closed, case-sensitive enums. The registry schema lists them, but the bundled
# engine reports nothing for a value outside them (measured 2026-12-10: "express",
# "SYNC", "DEBUG", "aws_owned_key" are all clean). CloudFormation rejects the
# deploy: the state machine handler with "Model validation failed (... failed
# validation constraint for keyword [enum])", the activity already at CreateStack
# with a PROPERTY_VALIDATION error that names no property in the stack event.
# The CreateStateMachine API has the same enums ("Member must satisfy enum value
# set"). Two to four values each, unchanged since the properties were added.

_pf_sfnenum_url := "https://docs.aws.amazon.com/step-functions/latest/apireference/API_CreateStateMachine.html"

_pf_sfnenum_sets := {
	"StateMachineType": {"STANDARD", "EXPRESS"},
	"LoggingConfiguration.Level": {"ALL", "ERROR", "FATAL", "OFF"},
	"EncryptionConfiguration.Type": {"AWS_OWNED_KEY", "CUSTOMER_MANAGED_KMS_KEY"},
}

_pf_sfnenum_fields := {
	"AWS::StepFunctions::StateMachine": ["StateMachineType", "LoggingConfiguration.Level", "EncryptionConfiguration.Type"],
	"AWS::StepFunctions::Activity": ["EncryptionConfiguration.Type"],
}

violation contains make_diag_full("pf-sfn-enum-values", "ERROR", name,
	sprintf("Properties.%s", [field]),
	sprintf("%s is '%s'; Step Functions accepts only %s (upper case, exactly); CloudFormation fails the deploy with \"failed validation constraint for keyword [enum]\"", [field, v, listed]),
	sprintf("Set %s to one of %s, spelled in upper case exactly as listed", [field, listed]),
	_pf_sfnenum_url) if {
	some rtype, fields in _pf_sfnenum_fields
	some name in resources_of_type(rtype)
	some field in fields
	allowed := _pf_sfnenum_sets[field]
	v := _pf_lit(name, sprintf("Properties.%s", [field]))
	is_string(v)
	not v in allowed
	listed := concat(", ", sort([x | some x in allowed]))
}
