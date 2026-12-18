package cdk_preflight

import rego.v1

# CreateNotificationRule: "The following event type could not be added to the notification rule: <id>.
# That event type is not valid for the following resource: <arn>." Event type IDs start with the
# service of the resource they belong to (codebuild-project-..., codecommit-repository-...,
# codedeploy-application-..., codepipeline-pipeline-...).
violation contains make_diag_full("pf-codestar-notification-event-type-resource", "ERROR", name,
	sprintf("Properties.EventTypeIds.%d", [i]),
	sprintf("Event type '%s' belongs to %s, but the rule's Resource is a %s resource; CodeStar Notifications rejects it with \"That event type is not valid for the following resource\"", [e, ek, rk]),
	sprintf("Use the %s- event types for this resource (aws codestar-notifications list-event-types lists them), or point Resource at the %s resource the event belongs to; one notification rule watches one resource, so events of two services need two rules", [rk, ek]),
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_CreateNotificationRule.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	rk := _pf_csnlib_resource_kind(name)
	rk in _pf_csnlib_kinds
	some i, _ in object.get(input.resources[name].properties, "EventTypeIds", [])
	e := _pf_lit(name, sprintf("Properties.EventTypeIds.%d", [i]))
	is_string(e)
	ek := split(e, "-")[0]
	ek in _pf_csnlib_kinds
	ek != rk
}
