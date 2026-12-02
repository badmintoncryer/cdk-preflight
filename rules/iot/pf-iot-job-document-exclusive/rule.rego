package cdk_preflight

import rego.v1

# Document is "Required if you don't specify a value for documentSource"; the two are
# alternatives, and CreateJob takes one.

# The raw properties object, when it is a literal object (not an intrinsic marker).
_pf_iotjx_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_iotjx_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_iotjx_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-iot-job-document-exclusive", "ERROR", name,
	"Properties.DocumentSource",
	"the job sets both Document and DocumentSource; an IoT job takes its document from one of them",
	"Keep either Document or DocumentSource",
	"https://docs.aws.amazon.com/iot/latest/apireference/API_CreateJob.html") if {
	some name in resources_of_type("AWS::IoT::Job")
	o := _pf_iotjx_raw(name, [])
	_pf_iotjx_present(o, "Document")
	_pf_iotjx_present(o, "DocumentSource")
}
