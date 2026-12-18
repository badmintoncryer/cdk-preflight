package cdk_preflight

import rego.v1

# CreateNotificationRule: "The target type could not be added to the notification rule because it is
# not valid: SQS." The registry schema leaves TargetType an open string. The API also accepted the
# lower-case spellings sns and awschatbotslack (api-probe 2026-12-18), so the comparison ignores case.
_pf_csntt_valid := {"sns", "awschatbotslack", "awschatbotmicrosoftteams"}

violation contains make_diag_full("pf-codestar-notification-target-type", "ERROR", name,
	sprintf("Properties.Targets.%d.TargetType", [i]),
	sprintf("TargetType '%s' is not a CodeStar Notifications target type; the rule is rejected with \"The target type could not be added to the notification rule because it is not valid\"", [tt]),
	"Use SNS (an SNS topic ARN), AWSChatbotSlack or AWSChatbotMicrosoftTeams (an AWS Chatbot channel configuration ARN); to reach SQS, Lambda or email, subscribe them to an SNS topic and target the topic",
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_Target.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	some i, _ in object.get(input.resources[name].properties, "Targets", [])
	tt := _pf_csnlib_target_type(name, i)
	is_string(tt)
	not lower(tt) in _pf_csntt_valid
}
