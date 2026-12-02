package cdk_preflight

import rego.v1

# RecordConfiguration.GSRSchemaARN is "Required for the S3 Tables destination"
# (schema prose). Judged on a literal StreamConfigurationList with no Fn::If.

# The raw properties object, when it is a literal object (not an intrinsic marker).
_pf_kchg_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_kchg_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_kchg_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-kinesis-channel-s3tables-gsr-schema", "ERROR", name,
	sprintf("Properties.StreamConfigurationList.%d.RecordConfiguration", [i]),
	"the channel delivers to S3 Tables but its stream's RecordConfiguration has no GSRSchemaARN; the S3 Tables destination needs a Glue Schema Registry schema",
	"Set RecordConfiguration.GSRSchemaARN to the schema of the records",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-kinesis-channel-recordconfiguration.html") if {
	some name in resources_of_type("AWS::Kinesis::Channel")
	o := _pf_kchg_raw(name, [])
	_pf_kchg_present(o, "S3TablesDestinationConfiguration")
	l := o.StreamConfigurationList
	is_array(l)
	some i, sc in l
	is_object(sc)
	not _pf_ll_marker(sc)
	rc := object.get(sc, "RecordConfiguration", null)
	is_object(rc)
	not _pf_ll_marker(rc)
	_pf_kchg_absent(rc, "GSRSchemaARN")
}
