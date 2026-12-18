package cdk_preflight

import rego.v1

# CreateNotificationRule: "The notification rule cannot be added to the resource. The account ID for
# the resource and the user account ID do not match. Notification rules can only be added to
# resources in the same AWS account." data.cdk_preflight.deploy_account is defined only when the
# stack's account is concrete; the rule stays silent otherwise.
violation contains make_diag_full("pf-codestar-notification-resource-account", "ERROR", name,
	"Properties.Resource",
	sprintf("Resource is in account %s but the notification rule deploys to %s; CodeStar Notifications only attaches rules to resources in its own account", [a, acct]),
	"Deploy the notification rule in the resource's own account (a rule cannot watch a resource in another account); to tell another account, target a topic in this account and subscribe the other account to it",
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_CreateNotificationRule.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	acct := data.cdk_preflight.deploy_account
	is_string(acct)
	a := _pf_csnlib_arn_part(resolve(name, "Properties.Resource"), 4)
	a != ""
	a != acct
}
