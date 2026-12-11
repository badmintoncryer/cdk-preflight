package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-glue-trigger-condition-logical-operator-enum", "ERROR", name,
	sprintf("Properties.Predicate.Conditions[%d].LogicalOperator", [i]),
	sprintf("Condition LogicalOperator %v is not EQUALS, the only value CreateTrigger accepts (case sensitive)", [op]),
	"Write LogicalOperator: EQUALS, or leave it out",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_Condition.html") if {
	some name in resources_of_type("AWS::Glue::Trigger")
	some i, _ in _pf_gluelib_conditions(name)
	op := _pf_lit(name, sprintf("Properties.Predicate.Conditions.%d.LogicalOperator", [i]))
	is_string(op)
	op != "EQUALS"
}
