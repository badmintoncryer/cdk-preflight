package cdk_preflight

import rego.v1

# ActionLogLineRoleArn is "Required when ActionLogLineCount is greater than 0" (schema
# prose only). Judged when the count is a literal above 0 and the role key is absent
# from a literal properties object.

# The raw properties object, when it is a literal object (not an intrinsic marker).
_pf_cwlalr_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_cwlalr_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_cwlalr_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-cloudwatch-logalarm-action-log-line-role", "ERROR", name,
	"Properties.ActionLogLineRoleArn",
	sprintf("ActionLogLineCount is %v but ActionLogLineRoleArn is not set; a log alarm needs the role to read the log lines it puts into notifications", [n]),
	"Set ActionLogLineRoleArn to a role CloudWatch can assume to read the log events, or set ActionLogLineCount to 0",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-logalarm.html") if {
	some name in resources_of_type("AWS::CloudWatch::LogAlarm")
	n := _pf_num(name, "Properties.ActionLogLineCount")
	n > 0
	o := _pf_cwlalr_raw(name, [])
	_pf_cwlalr_absent(o, "ActionLogLineRoleArn")
}
