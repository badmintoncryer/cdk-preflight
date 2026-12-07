package cdk_preflight

import rego.v1

# Graviton (arm64) workers are the G/R worker types with a .GRAVITON suffix and
# run on Glue 6.0 or later only. Only a numeric literal GlueVersion is judged.
violation contains make_diag_full("pf-glue-job-graviton-requires-glue-6", "ERROR", name,
	"Properties.WorkerType",
	sprintf("WorkerType %v with GlueVersion %v; Graviton (.GRAVITON) workers need Glue 6.0 or later", [wt, gv]),
	"Set GlueVersion to 6.0 or later, or drop the .GRAVITON suffix to run on x86",
	"https://docs.aws.amazon.com/glue/latest/dg/worker-types.html") if {
	some name in resources_of_type("AWS::Glue::Job")
	wt := _pf_gluelib_worker_type(name)
	endswith(wt, ".GRAVITON")
	gv := _pf_gluelib_glue_version(name)
	regex.match(`^[0-9]+(\.[0-9]+)?$`, gv)
	_pf_tonum(gv) < 6
}
