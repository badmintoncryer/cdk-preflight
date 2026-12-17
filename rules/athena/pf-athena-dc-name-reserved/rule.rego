package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-athena-dc-name-reserved", "ERROR", name,
	"Properties.Name",
	sprintf("data catalog name '%v' is reserved for the account's built-in Glue catalog; CreateDataCatalog fails with \"DataCatalog name %v is reserved.\"", [n, n]),
	"Pick another name; the reserved name is matched without regard to case, so 'awsdatacatalog' fails too. The built-in AwsDataCatalog already reads this account's Glue Data Catalog, so a GLUE catalog is only needed for another account's catalog-id",
	"https://docs.aws.amazon.com/athena/latest/APIReference/API_CreateDataCatalog.html") if {
	some name in resources_of_type("AWS::Athena::DataCatalog")
	n := _pf_lit(name, "Properties.Name")
	is_string(n)
	lower(n) == "awsdatacatalog"
}
