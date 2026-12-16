package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-iot-mitigationaction-name-charset", "ERROR", name,
	"Properties.ActionName",
	sprintf("ActionName '%s' has characters outside [A-Za-z0-9_-]; CreateMitigationAction answers \"Value '%s' at 'actionName' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_-]+\"", [n, n]),
	"Use only letters, digits, _ and - in the action name (no colon, although the CloudFormation schema allows one)",
	"https://docs.aws.amazon.com/iot/latest/apireference/API_CreateMitigationAction.html") if {
	some name in resources_of_type("AWS::IoT::MitigationAction")
	n := _pf_iotlib_lit(name, "Properties.ActionName")
	not regex.match(`^[A-Za-z0-9_-]+$`, n)
}
