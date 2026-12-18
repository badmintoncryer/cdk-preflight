package cdk_preflight

import rego.v1

# CreateNotificationRule: "The notification rule cannot be created or modified because the following
# notification event type ID is not valid: <id>." The list below is ListEventTypes in us-east-1 on
# 2026-12-18 (38 ids). AWS can add event types, so the rule warns instead of failing synth.
_pf_csnev_known := {
		"codebuild-project-build-phase-failure",
		"codebuild-project-build-phase-success",
		"codebuild-project-build-state-failed",
		"codebuild-project-build-state-in-progress",
		"codebuild-project-build-state-stopped",
		"codebuild-project-build-state-succeeded",
		"codecommit-repository-approvals-rule-override",
		"codecommit-repository-approvals-status-changed",
		"codecommit-repository-branches-and-tags-created",
		"codecommit-repository-branches-and-tags-deleted",
		"codecommit-repository-branches-and-tags-updated",
		"codecommit-repository-comments-on-commits",
		"codecommit-repository-comments-on-pull-requests",
		"codecommit-repository-pull-request-created",
		"codecommit-repository-pull-request-merged",
		"codecommit-repository-pull-request-source-updated",
		"codecommit-repository-pull-request-status-changed",
		"codedeploy-application-deployment-failed",
		"codedeploy-application-deployment-started",
		"codedeploy-application-deployment-succeeded",
		"codepipeline-pipeline-action-execution-canceled",
		"codepipeline-pipeline-action-execution-failed",
		"codepipeline-pipeline-action-execution-started",
		"codepipeline-pipeline-action-execution-succeeded",
		"codepipeline-pipeline-manual-approval-failed",
		"codepipeline-pipeline-manual-approval-needed",
		"codepipeline-pipeline-manual-approval-succeeded",
		"codepipeline-pipeline-pipeline-execution-canceled",
		"codepipeline-pipeline-pipeline-execution-failed",
		"codepipeline-pipeline-pipeline-execution-resumed",
		"codepipeline-pipeline-pipeline-execution-started",
		"codepipeline-pipeline-pipeline-execution-succeeded",
		"codepipeline-pipeline-pipeline-execution-superseded",
		"codepipeline-pipeline-stage-execution-canceled",
		"codepipeline-pipeline-stage-execution-failed",
		"codepipeline-pipeline-stage-execution-resumed",
		"codepipeline-pipeline-stage-execution-started",
		"codepipeline-pipeline-stage-execution-succeeded",
}

violation contains make_diag_full("pf-codestar-notification-event-type-id-known", "WARN", name,
	sprintf("Properties.EventTypeIds.%d", [i]),
	sprintf("'%s' is not an event type ID that CodeStar Notifications listed on 2026-12-18; an unknown ID is rejected with \"the following notification event type ID is not valid\"", [e]),
	"Copy the ID from aws codestar-notifications list-event-types (lower case, for example codebuild-project-build-state-succeeded); if it is new since 2026-12-18, ignore this warning",
	"https://docs.aws.amazon.com/dtconsole/latest/userguide/concepts.html#concepts-api") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	some i, _ in object.get(input.resources[name].properties, "EventTypeIds", [])
	e := _pf_lit(name, sprintf("Properties.EventTypeIds.%d", [i]))
	is_string(e)
	e != ""
	not e in _pf_csnev_known
}
