package cdk_preflight

import rego.v1

# Shared helpers for the AWS DMS rules (rules/dms/pf-dms-*).
# Loaded ahead of every rule (BUNDLED_LIBS); never emits diagnostics.
#
# The engines CreateEndpoint takes, per endpoint type, as DescribeEndpointTypes
# listed them in us-east-1 on 2026-12-18 (41 pairs, no Marker). EngineName is
# compared in lower case: CreateEndpoint took "MySQL" (api-probe 2026-12-18).

_pf_dmslib_source_engines := {
	"aurora", "aurora-postgresql", "azure-sql-managed-instance", "azuredb", "db2", "db2-zos", "dms-transfer",
	"docdb", "gcp-mysql", "mariadb", "mongodb", "mysql", "oracle", "postgres", "s3", "sqlserver", "sybase",
}

_pf_dmslib_target_engines := {
	"aurora", "aurora-postgresql", "aurora-postgresql-serverless", "aurora-serverless", "babelfish", "db2",
	"docdb", "dynamodb", "elasticsearch", "kafka", "kinesis", "mariadb", "mysql", "neptune", "opensearch",
	"oracle", "postgres", "redis", "redshift", "redshift-serverless", "s3", "sqlserver", "sybase", "timestream",
}

_pf_dmslib_engines := _pf_dmslib_source_engines | _pf_dmslib_target_engines
