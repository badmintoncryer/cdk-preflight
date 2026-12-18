package cdk_preflight

import rego.v1

# CloudFormation: "aws: prefixed tag key names are not allowed for external use."; the API itself
# answers "One or more of the following tag keys is reserved", for AWS:x too (api-probe 2026-12-18). The notification
# rule's Tags is a key-value map, which pf-tags-aws-prefix (Key/Value lists) does not read.
violation contains make_diag_full("pf-codestar-notification-tag-aws-prefix", "ERROR", name,
	"Properties.Tags",
	sprintf("Tag key '%s' starts with the reserved aws: prefix; the stack fails with \"aws: prefixed tag key names are not allowed for external use\"", [k]),
	"Rename the tag key so it does not start with aws: (in any letter case)",
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_CreateNotificationRule.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	props := input.resources[name].properties
	is_object(props)
	tags := object.get(props, "Tags", null)
	is_object(tags)
	some k, _ in tags
	startswith(lower(k), "aws:")
}
