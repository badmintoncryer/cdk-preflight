package cdk_preflight

import rego.v1

# EventSourceArn も SelfManagedEventSource も無いマッピングは、どのソースも指していない（スキーマでは両方任意）。
_pf_lesr_fix := "Set EventSourceArn (or SelfManagedEventSource for a self-managed Kafka cluster)"

_pf_lesr_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventsourcemapping.html"

violation contains make_diag_full("pf-lambda-esm-event-source-required", "ERROR", name,
	"Properties.EventSourceArn",
	"neither EventSourceArn nor SelfManagedEventSource; CreateEventSourceMapping rejects the mapping (\"Unrecognized event source.\")",
	_pf_lesr_fix, _pf_lesr_url) if {
	some name in _pf_lam_esm
	_pf_lam_props(name)
	not _pf_lam_has(name, "EventSourceArn")
	not _pf_lam_has(name, "SelfManagedEventSource")
}
