package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-glue-job-execution-class-enum", "ERROR", name,
	"Properties.ExecutionClass",
	sprintf("ExecutionClass %v is not STANDARD or FLEX (the value is case sensitive)", [c]),
	"Write STANDARD or FLEX in upper case",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_CreateJob.html") if {
	some name in resources_of_type("AWS::Glue::Job")
	c := _pf_lit(name, "Properties.ExecutionClass")
	is_string(c)
	not c in {"STANDARD", "FLEX"}
}
