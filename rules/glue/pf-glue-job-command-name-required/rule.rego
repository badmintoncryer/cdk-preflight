package cdk_preflight

import rego.v1

# The resource schema leaves Command.Name optional; CreateJob does not default it.
violation contains make_diag_full("pf-glue-job-command-name-required", "ERROR", name,
	"Properties.Command.Name",
	"The job Command has no Name; CreateJob fails with \"Command name should not be null or empty.\"",
	"Set Command.Name to glueetl (Spark), gluestreaming (Spark streaming) or pythonshell (Python shell)",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_JobCommand.html") if {
	some name in resources_of_type("AWS::Glue::Job")
	cmd := _pf_gluelib_get(name, "Command")
	is_object(cmd)
	object.get(cmd, "Name", "__pf_absent") == "__pf_absent"
}
