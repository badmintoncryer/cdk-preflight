package cdk_preflight

import rego.v1

# CreateEndpoint refuses an EngineName it does not know ("Invalid engine name:
# mssql"). The known names are the ones DescribeEndpointTypes lists
# (_pf_dmslib_engines); the comparison ignores case, as CreateEndpoint does.
violation contains make_diag_full("pf-dms-endpoint-engine-name", "ERROR", name,
	path,
	sprintf("EngineName '%s' is not an engine DMS knows; CreateEndpoint fails with \"Invalid engine name: %s\"", [v, v]),
	"Use the DMS engine name: sqlserver (not mssql), postgres (not postgresql), aurora-postgresql, mysql, mariadb, oracle, db2, mongodb, docdb, s3, dynamodb, kinesis, kafka, opensearch, redshift and so on; `aws dms describe-endpoint-types` lists them all",
	"https://docs.aws.amazon.com/dms/latest/APIReference/API_CreateEndpoint.html") if {
	some name in resources_of_type("AWS::DMS::Endpoint")
	path := "Properties.EngineName"
	v := _pf_lit(name, path)
	is_string(v)
	not lower(v) in _pf_dmslib_engines
}
