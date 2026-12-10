package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-firehose-processor-subrecord-type", "ERROR", name,
	sprintf("%s.ProcessingConfiguration.Processors.%d.Parameters", [path, i]),
	sprintf("SubRecordType is '%s'; the stream create fails with \"SubRecordType has to be one of JSON, DELIMITED\"", [v]),
	"Use JSON or DELIMITED",
	"https://docs.aws.amazon.com/firehose/latest/APIReference/API_Processor.html") if {
	some [name, path, i, t, pr] in _pf_fhlib_procs
	t == "RecordDeAggregation"
	some v in _pf_fhlib_params(pr, "SubRecordType")
	_pf_fhlib_lit(v)
	not v in {"JSON", "DELIMITED"}
}

# A RecordDeAggregation processor without any SubRecordType parameter is
# rejected with the same message (measured 2026-12-10, found by the emulator
# sweep). Only judged when every parameter name is a literal, so a
# SubRecordType hidden behind an intrinsic is never read as missing.
violation contains make_diag_full("pf-firehose-processor-subrecord-type", "ERROR", name,
	sprintf("%s.ProcessingConfiguration.Processors.%d.Parameters", [path, i]),
	"The RecordDeAggregation processor has no SubRecordType parameter; the stream create fails with \"SubRecordType has to be one of JSON, DELIMITED\"",
	"Add a SubRecordType parameter of JSON or DELIMITED",
	"https://docs.aws.amazon.com/firehose/latest/APIReference/API_Processor.html") if {
	some [name, path, i, t, pr] in _pf_fhlib_procs
	t == "RecordDeAggregation"
	ps := object.get(pr, "Parameters", [])
	is_array(ps)
	every p in ps {
		is_object(p)
		_pf_fhlib_lit(object.get(p, "ParameterName", null))
	}
	not _pf_fhlib_has_param(pr, "SubRecordType")
}
