package cdk_preflight

import rego.v1

# CreateFunction answers an HTTP_REQUEST configuration without Output with
# "httpRequestConfiguration.output must be specified" (bench 2026-12-05); the schema does not list
# Output as required.

# The raw properties object at path, when it is a literal object (not an intrinsic marker).
_pf_mtfho_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_mtfho_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_mtfho_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-mediatailor-function-http-output", "ERROR", name,
	"Properties.HttpRequestConfiguration.Output",
	"HttpRequestConfiguration has no Output; MediaTailor needs at least one output binding for an HTTP_REQUEST function",
	"Add Output with the session., temp., avail. or scte. keys the function sets",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-function.html") if {
	some name in resources_of_type("AWS::MediaTailor::Function")
	_pf_lit(name, "Properties.FunctionType") == "HTTP_REQUEST"
	o := _pf_mtfho_raw(name, ["HttpRequestConfiguration"])
	_pf_mtfho_absent(o, "Output")
}
