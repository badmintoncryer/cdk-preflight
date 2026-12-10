package cdk_preflight

import rego.v1

# The schema requires only TopicARN in a NotificationConfiguration; PutNotificationConfiguration
# needs at least one notification type. Left out, the call fails on the null member; an empty
# list fails on its own message.

_pf_asgntr_url := "https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_PutNotificationConfiguration.html"

violation contains make_diag_full("pf-asg-notification-types-required", "ERROR", name,
	sprintf("Properties.NotificationConfigurations.%d", [i]),
	"A notification configuration has no NotificationTypes; the group create fails with \"Value null at 'notificationTypes' failed to satisfy constraint: Member must not be null\"",
	"List the notification types to send, for example autoscaling:EC2_INSTANCE_LAUNCH", _pf_asgntr_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	some i, n in _pf_aslib_arr(name, ["NotificationConfigurations"])
	is_object(n)
	not "NotificationTypes" in object.keys(n)
}

violation contains make_diag_full("pf-asg-notification-types-required", "ERROR", name,
	sprintf("Properties.NotificationConfigurations.%d.NotificationTypes", [i]),
	"NotificationTypes is an empty list; the group create fails with \"At least one Notification Type must be specified.\"",
	"List the notification types to send, for example autoscaling:EC2_INSTANCE_LAUNCH", _pf_asgntr_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	some i, n in _pf_aslib_arr(name, ["NotificationConfigurations"])
	is_object(n)
	t := n.NotificationTypes
	is_array(t)
	count(t) == 0
}
