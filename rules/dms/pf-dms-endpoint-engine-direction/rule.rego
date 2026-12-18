package cdk_preflight

import rego.v1

# Some engines are only a source (mongodb, db2-zos, azuredb, ...) and some only a
# target (dynamodb, kinesis, kafka, redshift, ...). CreateEndpoint refuses the other
# direction with "Invalid engine parameters." (api-probe 2026-12-18: mongodb as a
# target, redshift, dynamodb and kinesis as a source). The pairs are the ones
# DescribeEndpointTypes lists (_pf_dmslib_*_engines); an engine DMS does not know
# is pf-dms-endpoint-engine-name's finding, not this rule's.
_pf_dmsdir_engines("source") := _pf_dmslib_source_engines

_pf_dmsdir_engines("target") := _pf_dmslib_target_engines

violation contains make_diag_full("pf-dms-endpoint-engine-direction", "ERROR", name,
	"Properties.EngineName",
	sprintf("EngineName '%s' cannot be a %s endpoint; CreateEndpoint fails with \"Invalid engine parameters.\"", [e, t]),
	sprintf("Use '%s' as the other endpoint type, or pick an engine DMS supports as a %s; `aws dms describe-endpoint-types` lists the engine and endpoint type pairs", [e, t]),
	"https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Introduction.Sources.html") if {
	some name in resources_of_type("AWS::DMS::Endpoint")
	t := _pf_lit(name, "Properties.EndpointType")
	t in {"source", "target"}
	v := _pf_lit(name, "Properties.EngineName")
	is_string(v)
	e := lower(v)
	e in _pf_dmslib_engines
	not e in _pf_dmsdir_engines(t)
}
