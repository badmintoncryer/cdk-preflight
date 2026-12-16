package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-iot-jobtemplate-id-charset", "ERROR", name,
	"Properties.JobTemplateId",
	sprintf("JobTemplateId '%s' has characters outside [A-Za-z0-9_-]; CreateJobTemplate answers \"Value '%s' at 'jobTemplateId' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_-]+\"", [n, n]),
	"Use only letters, digits, _ and - in the job template id",
	"https://docs.aws.amazon.com/iot/latest/apireference/API_CreateJobTemplate.html") if {
	some name in resources_of_type("AWS::IoT::JobTemplate")
	n := _pf_iotlib_lit(name, "Properties.JobTemplateId")
	not regex.match(`^[A-Za-z0-9_-]+$`, n)
}
