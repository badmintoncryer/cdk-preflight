package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-iot-scheduledaudit-name-charset", "ERROR", name,
	"Properties.ScheduledAuditName",
	sprintf("ScheduledAuditName '%s' has characters outside [A-Za-z0-9_-]; CreateScheduledAudit answers \"Value '%s' at 'scheduledAuditName' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_-]+\"", [n, n]),
	"Use only letters, digits, _ and - in the scheduled audit name (no colon, although the CloudFormation schema allows one)",
	"https://docs.aws.amazon.com/iot/latest/apireference/API_CreateScheduledAudit.html") if {
	some name in resources_of_type("AWS::IoT::ScheduledAudit")
	n := _pf_iotlib_lit(name, "Properties.ScheduledAuditName")
	not regex.match(`^[A-Za-z0-9_-]+$`, n)
}
