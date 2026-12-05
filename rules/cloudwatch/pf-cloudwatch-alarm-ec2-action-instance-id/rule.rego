package cdk_preflight

import rego.v1

# An EC2 action (arn:aws:automate:<region>:ec2:stop|terminate|reboot|recover) acts
# on the instance named by the alarm metric's InstanceId dimension. PutMetricAlarm
# rejects an alarm on a single metric without that dimension ("Invalid use of EC2
# action. An EC2 action can only be used if the alarm is monitoring an EC2
# instance."), but CloudFormation only reports it as a GeneralServiceException
# after the stack has started. Judged only for the single-metric form, when Dimensions is absent or a literal list of
# literal names none of which is InstanceId.
_pf_cwec2id_has_ec2_action(name) if {
	some key in _pf_cwlib_action_keys
	some item in flatten_list(name, sprintf("Properties.%s", [key]))
	parts := _pf_cwlib_arn(item.value)
	parts[2] == "automate"
	parts[4] == "ec2"
}

_pf_cwec2id_no_instance_dim(props) if object.get(props, "Dimensions", "__pf_absent") == "__pf_absent"

_pf_cwec2id_no_instance_dim(props) if {
	dims := object.get(props, "Dimensions", null)
	is_array(dims)
	every d in dims {
		is_object(d)
		not _pf_ll_marker(d)
		n := object.get(d, "Name", null)
		is_string(n)
		n != "InstanceId"
	}
}

violation contains make_diag_full("pf-cloudwatch-alarm-ec2-action-instance-id", "ERROR", name,
	"Properties.Dimensions",
	"The alarm has an EC2 action but its metric has no InstanceId dimension; PutMetricAlarm rejects it (An EC2 action can only be used if the alarm is monitoring an EC2 instance)",
	"Alarm on a metric with the InstanceId dimension of the instance to stop, terminate, reboot or recover",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/UsingAlarmActions.html") if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	props := input.resources[name].properties
	is_object(props)
	is_string(object.get(props, "MetricName", null))
	object.get(props, "Metrics", "__pf_absent") == "__pf_absent"
	_pf_cwec2id_has_ec2_action(name)
	_pf_cwec2id_no_instance_dim(props)
}
