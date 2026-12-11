package cdk_preflight

import rego.v1

# A CONDITIONAL trigger with a Predicate that lists no condition. A missing
# Predicate is pf-glue-trigger-conditional-requires-predicate.
_pf_gluetrigcond_none(p) if object.get(p, "Conditions", "__pf_absent") == "__pf_absent"

_pf_gluetrigcond_none(p) if {
	c := p.Conditions
	is_array(c)
	count(c) == 0
}

violation contains make_diag_full("pf-glue-trigger-predicate-conditions-required", "ERROR", name,
	"Properties.Predicate.Conditions",
	"The CONDITIONAL trigger's Predicate lists no condition; CreateTrigger fails with \"Conditions cannot be null or empty\"",
	"Add Predicate.Conditions with at least one entry, e.g. { JobName: <upstream job>, State: SUCCEEDED, LogicalOperator: EQUALS }",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_CreateTrigger.html") if {
	some name in resources_of_type("AWS::Glue::Trigger")
	_pf_gluelib_trigger_type(name) == "CONDITIONAL"
	p := _pf_gluelib_predicate(name)
	_pf_gluetrigcond_none(p)
}
