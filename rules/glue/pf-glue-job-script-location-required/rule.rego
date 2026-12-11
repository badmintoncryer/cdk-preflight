package cdk_preflight

import rego.v1

# The resource schema leaves Command.ScriptLocation optional; CreateJob refuses
# a job without one for every command and job mode (VISUAL and NOTEBOOK too).
_pf_gluejobscript_none(cmd) if object.get(cmd, "ScriptLocation", "__pf_absent") == "__pf_absent"

_pf_gluejobscript_none(cmd) if cmd.ScriptLocation == ""

violation contains make_diag_full("pf-glue-job-script-location-required", "ERROR", name,
	"Properties.Command.ScriptLocation",
	"The job Command has no ScriptLocation; CreateJob fails with \"Script location cannot be null or empty for <command> command\"",
	"Set Command.ScriptLocation to the s3:// path of the job script (with CDK glue-alpha, pass Code.fromAsset or Code.fromBucket)",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_JobCommand.html") if {
	some name in resources_of_type("AWS::Glue::Job")
	cmd := _pf_gluelib_get(name, "Command")
	is_object(cmd)
	_pf_gluejobscript_none(cmd)
}
