package cdk_preflight

import rego.v1

# IcebergInput without IcebergTableInput (whose Location the resource schema
# requires) takes the table location from TableInput.StorageDescriptor.
_pf_glueiceloc_has_sd_location(name) if {
	ti := _pf_gluelib_get(name, "TableInput")
	is_object(ti)
	object.get(ti, ["StorageDescriptor", "Location"], "__pf_absent") != "__pf_absent"
}

violation contains make_diag_full("pf-glue-table-iceberg-location-required", "ERROR", name,
	"Properties.TableInput.StorageDescriptor.Location",
	"The Iceberg table has no location; CreateTable fails with \"Location information cannot be null while creating an iceberg table\"",
	"Set TableInput.StorageDescriptor.Location to the s3:// prefix the Iceberg metadata goes to",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_CreateTable.html") if {
	some name in resources_of_type("AWS::Glue::Table")
	is_object(_pf_gluelib_get(name, "TableInput"))
	otf := _pf_gluelib_get(name, "OpenTableFormatInput")
	is_object(otf)
	ii := object.get(otf, "IcebergInput", null)
	is_object(ii)
	object.get(ii, "IcebergTableInput", "__pf_absent") == "__pf_absent"
	not _pf_glueiceloc_has_sd_location(name)
}
