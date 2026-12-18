package cdk_preflight

import rego.v1

# CreateNotificationRule with 51 tags: "The maximum number of tags for an AWS resource has been
# reached." (api-probe 2026-12-18). The notification rule's Tags is a key-value map, which
# pf-tags-count-max (Key/Value lists) does not count.
violation contains make_diag_full("pf-codestar-notification-tags-max", "ERROR", name,
	"Properties.Tags",
	sprintf("The notification rule has %d tags; CodeStar Notifications allows at most 50 (\"The maximum number of tags for an AWS resource has been reached\")", [n]),
	"Reduce the notification rule's tags to 50 or fewer; Tags.of() adds tags from every enclosing scope, so exclude this resource type there if the stack carries many",
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_CreateNotificationRule.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	props := input.resources[name].properties
	is_object(props)
	tags := object.get(props, "Tags", null)
	is_object(tags)
	n := count(tags)
	n > 50
}
