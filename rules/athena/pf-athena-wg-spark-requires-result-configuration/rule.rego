package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-athena-wg-spark-requires-result-configuration", "ERROR", name,
	"Properties.WorkGroupConfiguration.ResultConfiguration",
	sprintf("the workgroup selects '%v' but has no ResultConfiguration; CreateWorkGroup fails with \"ResultConfiguration is required.\"", [ev]),
	"Add WorkGroupConfiguration.ResultConfiguration.OutputLocation (s3://<bucket>/<prefix>/) for the Spark calculation results; ManagedQueryResultsConfiguration does not take its place for a Spark workgroup",
	"https://docs.aws.amazon.com/athena/latest/APIReference/API_WorkGroupConfiguration.html") if {
	some name in resources_of_type("AWS::Athena::WorkGroup")
	cfg := _pf_athlib_wgcfg(name)
	ev := _pf_oval(_pf_athlib_obj(cfg, "EngineVersion"), "SelectedEngineVersion")
	is_string(ev)
	startswith(ev, "PySpark")
	not _pf_athlib_has(cfg, "ResultConfiguration")
}
