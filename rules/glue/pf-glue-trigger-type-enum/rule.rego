package cdk_preflight

import rego.v1

# The resource schema leaves Type an open string; the API model closes it.
violation contains make_diag_full("pf-glue-trigger-type-enum", "ERROR", name,
	"Properties.Type",
	sprintf("Trigger Type %v is not one of SCHEDULED, CONDITIONAL, ON_DEMAND, EVENT (the value is case sensitive)", [t]),
	"Write the type in upper case: SCHEDULED, CONDITIONAL, ON_DEMAND or EVENT",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_CreateTrigger.html") if {
	some name in resources_of_type("AWS::Glue::Trigger")
	t := _pf_lit(name, "Properties.Type")
	is_string(t)
	not t in {"SCHEDULED", "CONDITIONAL", "ON_DEMAND", "EVENT"}
}
