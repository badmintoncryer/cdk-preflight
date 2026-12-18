package cdk_preflight

import rego.v1

# CreateNotificationRule: "Cannot create or modify the notification rule because at least one
# eventTypeId is required." The registry schema has no minItems on EventTypeIds.
violation contains make_diag_full("pf-codestar-notification-event-type-ids-empty", "ERROR", name,
	"Properties.EventTypeIds",
	"EventTypeIds is empty; CodeStar Notifications rejects the rule with \"at least one eventTypeId is required\"",
	"List at least one event type for the rule's resource (aws codestar-notifications list-event-types lists them), or remove the notification rule",
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_CreateNotificationRule.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	props := input.resources[name].properties
	is_object(props)
	l := object.get(props, "EventTypeIds", null)
	is_array(l)
	count(l) == 0
}
