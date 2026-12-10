package cdk_preflight

import rego.v1

# Two resolvers on the same API, type and field: the second CreateResolver is
# refused. Only literal names on an API created in this template are compared.
# Reported on the logical id that sorts later, once per pair.
_pf_resduplicatefield_key(n) := [api, t, f] if {
	api := resolve(n, "Properties.ApiId")
	api in resources_of_type("AWS::AppSync::GraphQLApi")
	t := _pf_lit(n, "Properties.TypeName")
	is_string(t)
	f := _pf_lit(n, "Properties.FieldName")
	is_string(f)
}

violation contains make_diag_full("pf-appsync-res-duplicate-field", "ERROR", name,
	"Properties.FieldName",
	sprintf("resolver %s attaches to %s.%s, which resolver %s of the same API already attaches to; AppSync allows one resolver per field and the second create fails", [name, k[1], k[2], other]),
	"Keep one resolver per field. To run several steps on one field, make it a PIPELINE resolver and move the steps into AWS::AppSync::FunctionConfiguration resources listed in PipelineConfig.Functions",
	"https://docs.aws.amazon.com/appsync/latest/APIReference/API_CreateResolver.html") if {
	some name in resources_of_type("AWS::AppSync::Resolver")
	k := _pf_resduplicatefield_key(name)
	some other in resources_of_type("AWS::AppSync::Resolver")
	other < name
	_pf_resduplicatefield_key(other) == k
}
