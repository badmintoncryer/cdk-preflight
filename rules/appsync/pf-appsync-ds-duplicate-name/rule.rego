package cdk_preflight

import rego.v1

# Two data sources with the same Name on one API (GraphQL or Event API created in
# this template): the second CreateDataSource is refused. Only literal names are
# compared; reported on the logical id that sorts later, once per pair.
_pf_dsduplicatename_key(n) := [api, nm] if {
	api := resolve(n, "Properties.ApiId")
	_pf_dsduplicatename_api(api)
	nm := _pf_lit(n, "Properties.Name")
	is_string(nm)
}

_pf_dsduplicatename_api(api) if api in resources_of_type("AWS::AppSync::GraphQLApi")

_pf_dsduplicatename_api(api) if api in resources_of_type("AWS::AppSync::Api")

violation contains make_diag_full("pf-appsync-ds-duplicate-name", "ERROR", name,
	"Properties.Name",
	sprintf("data source %s is named '%s', which data source %s of the same API already uses; the second create fails with 'Data source with name %s already exists'", [name, k[1], other, k[1]]),
	"Give each data source of an API its own Name, and point each resolver or function's DataSourceName at the one it should use",
	"https://docs.aws.amazon.com/appsync/latest/APIReference/API_CreateDataSource.html") if {
	some name in resources_of_type("AWS::AppSync::DataSource")
	k := _pf_dsduplicatename_key(name)
	some other in resources_of_type("AWS::AppSync::DataSource")
	other < name
	_pf_dsduplicatename_key(other) == k
}
