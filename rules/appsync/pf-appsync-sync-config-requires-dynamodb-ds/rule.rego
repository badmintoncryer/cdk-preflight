package cdk_preflight

import rego.v1

# SyncConfig (conflict detection) exists only for DynamoDB data sources: a
# resolver or function whose data source, created in this template on the same
# API, has another type is refused with "SyncConfig can only be specified for a
# resolver attached to a DynamoDB data source." Measured on the API for NONE,
# HTTP, AWS_LAMBDA and AMAZON_EVENTBRIDGE (2026-12-10); other types are not
# judged.
_pf_syncconfigddb_types := {"NONE", "HTTP", "AWS_LAMBDA", "AMAZON_EVENTBRIDGE"}

_pf_syncconfigddb_ds_type(n) := t if {
	sc := object.get(input.resources[n].properties, "SyncConfig", null)
	is_object(sc)
	count(sc) > 0
	api := resolve(n, "Properties.ApiId")
	api in resources_of_type("AWS::AppSync::GraphQLApi")
	dsn := _pf_lit(n, "Properties.DataSourceName")
	is_string(dsn)
	some d in resources_of_type("AWS::AppSync::DataSource")
	resolve(d, "Properties.ApiId") == api
	_pf_lit(d, "Properties.Name") == dsn
	t := _pf_lit(d, "Properties.Type")
	t in _pf_syncconfigddb_types
}

violation contains make_diag_full("pf-appsync-sync-config-requires-dynamodb-ds", "ERROR", name,
	"Properties.SyncConfig",
	sprintf("resolver %s sets SyncConfig but its data source is of type %s; AppSync accepts SyncConfig only on a resolver attached to a DynamoDB data source", [name, t]),
	"Remove SyncConfig, or attach the resolver to an AMAZON_DYNAMODB data source with DynamoDBConfig.Versioned: true (conflict detection needs a versioned table)",
	"https://docs.aws.amazon.com/appsync/latest/devguide/conflict-detection-and-sync.html") if {
	some name in resources_of_type("AWS::AppSync::Resolver")
	t := _pf_syncconfigddb_ds_type(name)
}

violation contains make_diag_full("pf-appsync-sync-config-requires-dynamodb-ds", "ERROR", name,
	"Properties.SyncConfig",
	sprintf("function %s sets SyncConfig but its data source is of type %s; AppSync accepts SyncConfig only with a DynamoDB data source", [name, t]),
	"Remove SyncConfig, or point DataSourceName at an AMAZON_DYNAMODB data source with DynamoDBConfig.Versioned: true (conflict detection needs a versioned table)",
	"https://docs.aws.amazon.com/appsync/latest/devguide/conflict-detection-and-sync.html") if {
	some name in resources_of_type("AWS::AppSync::FunctionConfiguration")
	t := _pf_syncconfigddb_ds_type(name)
}
