package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-iot-scheduledaudit-target-checks", "ERROR", name,
	"Properties.TargetCheckNames",
	"TargetCheckNames is an empty list; CreateScheduledAudit answers \"Argument targetCheckNames is required\"",
	"Name at least one audit check that is enabled for the account",
	"https://docs.aws.amazon.com/iot/latest/apireference/API_CreateScheduledAudit.html") if {
	some name in resources_of_type("AWS::IoT::ScheduledAudit")
	v := object.get(_pf_iotlib_props(name), "TargetCheckNames", null)
	is_array(v)
	count(v) == 0
}
