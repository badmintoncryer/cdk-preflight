package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-glue-trigger-predicate-logical-enum", "ERROR", name,
	"Properties.Predicate.Logical",
	sprintf("Predicate Logical %v is not AND or ANY (the value is case sensitive)", [l]),
	"Write AND (every condition) or ANY (one condition is enough), in upper case",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_Predicate.html") if {
	some name in resources_of_type("AWS::Glue::Trigger")
	l := _pf_lit(name, "Properties.Predicate.Logical")
	is_string(l)
	not l in {"AND", "ANY"}
}
