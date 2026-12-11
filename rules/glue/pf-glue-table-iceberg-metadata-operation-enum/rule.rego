package cdk_preflight

import rego.v1

# A missing MetadataOperation is pf-glue-table-iceberg-metadata-operation.
violation contains make_diag_full("pf-glue-table-iceberg-metadata-operation-enum", "ERROR", name,
	"Properties.OpenTableFormatInput.IcebergInput.MetadataOperation",
	sprintf("IcebergInput MetadataOperation %v is not CREATE, the only value CreateTable accepts (case sensitive)", [op]),
	"Write MetadataOperation: CREATE",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_IcebergInput.html") if {
	some name in resources_of_type("AWS::Glue::Table")
	op := _pf_lit(name, "Properties.OpenTableFormatInput.IcebergInput.MetadataOperation")
	is_string(op)
	op != "CREATE"
}
