package cdk_preflight

import rego.v1

# CreateInstanceEventWindow: "If you specify a cron expression, you can't specify a time range"
# (and the reverse); the registry schema says "Exactly one of TimeRanges or CronExpression".

# The raw properties object at path, when it is a literal object (not an intrinsic marker).
_pf_ec2iew_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_ec2iew_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_ec2iew_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-ec2-instance-event-window-time-or-cron", "ERROR", name,
	"Properties.CronExpression",
	"the event window sets both TimeRanges and CronExpression; EC2 takes one of them",
	"Keep either TimeRanges or CronExpression",
	"https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateInstanceEventWindow.html") if {
	some name in resources_of_type("AWS::EC2::InstanceEventWindow")
	o := _pf_ec2iew_raw(name, [])
	_pf_ec2iew_present(o, "TimeRanges")
	_pf_ec2iew_present(o, "CronExpression")
}
