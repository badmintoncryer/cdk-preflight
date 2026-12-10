package cdk_preflight

import rego.v1

# The schema requires only TopicARN in a NotificationConfiguration; PutNotificationConfiguration
# needs at least one notification type.

_pf_asgntr_url := "https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_PutNotificationConfiguration.html"

violation contains make_diag_full("pf-asg-notification-types-required", "ERROR", name,
	sprintf("Properties.NotificationConfigurations.%d", [i]),
	"A notification configuration names no NotificationTypes (absent or empty); the group create fails with \"At least one Notification Type must be specified.\"",
	"List the notification types to send, for example autoscaling:EC2_INSTANCE_LAUNCH", _pf_asgntr_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	some i, n in _pf_aslib_arr(name, ["NotificationConfigurations"])
	is_object(n)
	not _pf_asgntr_has_types(n)
}

_pf_asgntr_has_types(n) if {
	t := object.get(n, "NotificationTypes", "__pf_absent")
	t != "__pf_absent"
	not _pf_asgntr_empty(t)
}

_pf_asgntr_empty(t) if {
	is_array(t)
	count(t) == 0
}
