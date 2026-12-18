package cdk_preflight

import rego.v1

# CreateNotificationRule: "The SNS topic cannot be added to the notification rule. The target SNS topic
# account ID and the user account ID do not match. SNS topics can only be added if they are in the
# same AWS account as the notification rule." data.cdk_preflight.deploy_account is defined only when
# the stack's account is concrete; the rule stays silent otherwise.
violation contains make_diag_full("pf-codestar-notification-sns-target-account", "ERROR", name,
	sprintf("Properties.Targets.%d.TargetAddress", [i]),
	sprintf("Target %d is an SNS topic in account %s but the notification rule deploys to %s; CodeStar Notifications only publishes to topics in its own account", [i, a, acct]),
	"Target a topic in the notification rule's own account and subscribe the other account's endpoint to it (SNS subscriptions can cross accounts)",
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_Target.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	acct := data.cdk_preflight.deploy_account
	is_string(acct)
	some i, _ in object.get(input.resources[name].properties, "Targets", [])
	v := resolve(name, sprintf("Properties.Targets.%d.TargetAddress", [i]))
	_pf_csnlib_arn_part(v, 2) == "sns"
	a := _pf_csnlib_arn_part(v, 4)
	a != ""
	a != acct
}
