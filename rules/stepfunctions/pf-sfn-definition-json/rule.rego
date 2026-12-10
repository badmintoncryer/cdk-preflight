package cdk_preflight

import rego.v1

# A literal DefinitionString must be a JSON object. CreateStateMachine rejects text
# that does not parse (INVALID_JSON_DESCRIPTION) and JSON that is not an object
# ("Definition must be a valid JSON object"); the bundled engine reports neither
# (measured 2026-12-10). Only a literal string is judged: an Fn::Sub / Fn::Join is a
# marker object in the raw properties, and DefinitionSubstitutions are applied by
# CloudFormation before the call, so a template that uses them is skipped.

_pf_sfnjson_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-stepfunctions-statemachine.html"

_pf_sfnjson_fix := "Write DefinitionString as the JSON text of an ASL object ({\"StartAt\": ..., \"States\": {...}}), or move the definition to the Definition property as an object so CloudFormation serializes it"

_pf_sfnjson_def(name) := def if {
	props := input.resources[name].properties
	is_object(props)
	def := object.get(props, "DefinitionString", null)
	is_string(def)
	object.get(props, "DefinitionSubstitutions", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-sfn-definition-json", "ERROR", name,
	"Properties.DefinitionString",
	"DefinitionString is not valid JSON; CreateStateMachine fails with \"Invalid State Machine Definition: 'INVALID_JSON_DESCRIPTION\"",
	_pf_sfnjson_fix, _pf_sfnjson_url) if {
	some name in resources_of_type("AWS::StepFunctions::StateMachine")
	def := _pf_sfnjson_def(name)
	not json.is_valid(def)
}

violation contains make_diag_full("pf-sfn-definition-json", "ERROR", name,
	"Properties.DefinitionString",
	"DefinitionString is JSON but not an object; CreateStateMachine fails with \"Definition must be a valid JSON object\"",
	_pf_sfnjson_fix, _pf_sfnjson_url) if {
	some name in resources_of_type("AWS::StepFunctions::StateMachine")
	def := _pf_sfnjson_def(name)
	json.is_valid(def)
	not is_object(json.unmarshal(def))
}
