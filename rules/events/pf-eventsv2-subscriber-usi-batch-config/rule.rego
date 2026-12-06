package cdk_preflight

import rego.v1

# A subscriber whose TargetArn is a universal service integration (arn:...:events:::aws-sdk:...)
# is rejected without BatchConfiguration: "BatchConfiguration must be provided with valid
# MaxBatchSize and MaxBatchWindow values for USI targets" (bench 2026-12-05). The schema makes
# BatchConfiguration optional and documents defaults for it.

# The raw properties object at path, when it is a literal object (not an intrinsic marker).
_pf_ev2usi_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_ev2usi_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_ev2usi_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-eventsv2-subscriber-usi-batch-config", "ERROR", name,
	"Properties.BatchConfiguration",
	"the subscriber targets a universal service integration but sets no BatchConfiguration; EventBridge requires it for these targets",
	"Add BatchConfiguration with MaxBatchSize 1 and MaxBatchWindowInSeconds",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-eventsv2-subscriber-batchconfiguration.html") if {
	some name in resources_of_type("AWS::EventsV2::Subscriber")
	t := _pf_lit(name, "Properties.InvokeConfiguration.TargetArn")
	is_string(t)
	regex.match(`^arn:[a-z-]+:events:::aws-sdk:`, t)
	o := _pf_ev2usi_raw(name, [])
	_pf_ev2usi_absent(o, "BatchConfiguration")
}
