package cdk_preflight

import rego.v1

# CreateNotificationRule: "The notification rule was not created because another notification rule
# already exists with the same name. Notification rule names must be unique within an AWS account."
# Two rules of one template with the same literal Name are certain to collide.
violation contains make_diag_full("pf-codestar-notification-name-unique", "ERROR", name,
	"Properties.Name",
	sprintf("Notification rules %s and %s both have the Name '%s'; names are unique in an account, so the second one fails with ResourceAlreadyExistsException", [other, name, n]),
	"Give each notification rule its own Name (for example add the resource or the target to it); a name already used by a rule outside this stack collides the same way",
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_CreateNotificationRule.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	n := _pf_lit(name, "Properties.Name")
	is_string(n)
	some other in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	other < name
	_pf_lit(other, "Properties.Name") == n
}
