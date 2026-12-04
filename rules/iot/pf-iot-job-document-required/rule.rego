package cdk_preflight

import rego.v1

# CreateJob needs the job document from Document, DocumentSource, or a job template.

# The raw properties object, when it is a literal object (not an intrinsic marker).
_pf_iotjd_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_iotjd_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_iotjd_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-iot-job-document-required", "ERROR", name,
	"Properties.Document",
	"the job sets none of Document, DocumentSource and JobTemplateArn; an IoT job needs a job document",
	"Add Document (inline JSON) or DocumentSource (an S3 URL), or create the job from a job template",
	"https://docs.aws.amazon.com/iot/latest/apireference/API_CreateJob.html") if {
	some name in resources_of_type("AWS::IoT::Job")
	o := _pf_iotjd_raw(name, [])
	_pf_iotjd_absent(o, "Document")
	_pf_iotjd_absent(o, "DocumentSource")
	_pf_iotjd_absent(o, "JobTemplateArn")
}
