package cdk_preflight

import rego.v1

# The keys that name the connector Lambda of a LAMBDA catalog. Either one of them is
# present (the pairing rules pf-athena-dc-lambda-* judge which), or the catalog fails.
_pf_athena_dc_lambda_fn_keys := {"function", "metadata-function", "record-function"}

# Parameters absent or written as an empty map.
violation contains make_diag_full("pf-athena-dc-lambda-requires-function", "ERROR", name,
	"Properties.Parameters",
	"the LAMBDA catalog has no Parameters; CreateDataCatalog fails with \"Lambda catalog parameters cannot be empty.\"",
	"Set Parameters.function to the ARN of the connector Lambda function (or metadata-function and record-function for a connector split in two)",
	"https://docs.aws.amazon.com/athena/latest/APIReference/API_CreateDataCatalog.html") if {
	some name in resources_of_type("AWS::Athena::DataCatalog")
	_pf_lit(name, "Properties.Type") == "LAMBDA"
	p := object.get(_pf_athlib_props(name), "Parameters", {})
	p == {}
}

# Parameters with other keys only. A whole-map intrinsic is a marker object whose
# keys start with "__"; it is not read as "other keys".
violation contains make_diag_full("pf-athena-dc-lambda-requires-function", "ERROR", name,
	"Properties.Parameters",
	sprintf("the LAMBDA catalog's Parameters (%v) name no connector function; CreateDataCatalog fails with \"Lambda catalogs require that either the metadata-function and record-function parameters or the function parameter be set, but not both.\"", [concat(", ", sort(object.keys(p)))]),
	"Add Parameters.function with the ARN of the connector Lambda function (or metadata-function and record-function for a connector split in two)",
	"https://docs.aws.amazon.com/athena/latest/APIReference/API_CreateDataCatalog.html") if {
	some name in resources_of_type("AWS::Athena::DataCatalog")
	_pf_lit(name, "Properties.Type") == "LAMBDA"
	p := object.get(_pf_athlib_props(name), "Parameters", {})
	is_object(p)
	count(p) > 0
	not _pf_athena_dc_lambda_marker(p)
	count({k | some k, _ in p; _pf_athena_dc_lambda_fn_keys[k]}) == 0
}

_pf_athena_dc_lambda_marker(p) if {
	some k, _ in p
	startswith(k, "__")
}
