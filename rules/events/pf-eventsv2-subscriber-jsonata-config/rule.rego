package cdk_preflight

import rego.v1

# Transformer.JsonataConfiguration is "Required when Type is JSONATA" (schema prose only).

# The raw properties object, when it is a literal object (not an intrinsic marker).
_pf_evjsn_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_evjsn_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_evjsn_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-eventsv2-subscriber-jsonata-config", "ERROR", name,
	"Properties.Transformer.JsonataConfiguration",
	"Transformer.Type is JSONATA but JsonataConfiguration is not set; a JSONATA transformer needs the expression to run",
	"Add JsonataConfiguration with the expression, or use Type RAW or WITH_METADATA",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-eventsv2-subscriber-transformer.html") if {
	some name in resources_of_type("AWS::EventsV2::Subscriber")
	_pf_lit(name, "Properties.Transformer.Type") == "JSONATA"
	o := _pf_evjsn_raw(name, ["Transformer"])
	_pf_evjsn_absent(o, "JsonataConfiguration")
}
