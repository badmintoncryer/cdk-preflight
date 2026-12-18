package cdk_preflight

import rego.v1

# CreateNotificationRule checks that TargetAddress is the ARN of a resource of the TargetType:
# "The target address is not a resource for the target type. The value for a target address must be
# the ARN for a resource of the target type." (an SQS queue or a Chatbot ARN under SNS, an SNS topic
# under AWSChatbotSlack), and "the target ARN is not valid" for a value that is no ARN at all.
_pf_csnta_doc := "https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_Target.html"

_pf_csnta_addr(name, i) := resolve(name, sprintf("Properties.Targets.%d.TargetAddress", [i]))

# What the address points at, when it is known not to be an SNS topic: a literal ARN of another
# service, or a reference to a resource in the template of a type that is not a topic and has an ARN
# (custom resources are left out: they can return any ARN).
_pf_csnta_other_types := {
	"AWS::SQS::Queue", "AWS::Lambda::Function", "AWS::S3::Bucket", "AWS::Events::EventBus",
	"AWS::Logs::LogGroup", "AWS::Kinesis::Stream", "AWS::IAM::Role",
}

_pf_csnta_not_topic(v) := sprintf("a %s ARN", [s]) if {
	s := _pf_csnlib_arn_part(v, 2)
	s != "sns"
}

_pf_csnta_not_topic(v) := sprintf("%s (%s)", [id, tp]) if {
	id := _pf_csnlib_ref(v)
	some tp in _pf_csnta_other_types
	_pf_csnlib_is_type(id, tp)
}

_pf_csnta_topic(v) if _pf_csnlib_arn_part(v, 2) == "sns"

_pf_csnta_topic(v) if {
	id := _pf_csnlib_ref(v)
	_pf_csnlib_is_type(id, "AWS::SNS::Topic")
}

violation contains make_diag_full("pf-codestar-notification-target-address-type", "ERROR", name,
	sprintf("Properties.Targets.%d.TargetAddress", [i]),
	sprintf("Target %d has TargetType SNS but its TargetAddress is %s, not an SNS topic; CodeStar Notifications rejects it with \"The target address is not a resource for the target type\"", [i, s]),
	"Point TargetAddress at an SNS topic ARN (Ref of an AWS::SNS::Topic); to deliver to a queue or a function, subscribe it to that topic",
	_pf_csnta_doc) if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	some i, _ in object.get(input.resources[name].properties, "Targets", [])
	_pf_csnlib_target_type(name, i) == "SNS"
	s := _pf_csnta_not_topic(_pf_csnta_addr(name, i))
}

violation contains make_diag_full("pf-codestar-notification-target-address-type", "ERROR", name,
	sprintf("Properties.Targets.%d.TargetAddress", [i]),
	sprintf("Target %d has TargetType %s but its TargetAddress is an SNS topic; CodeStar Notifications rejects it with \"The target address is not a resource for the target type\"", [i, tt]),
	"Use TargetType SNS for a topic; AWSChatbotSlack and AWSChatbotMicrosoftTeams take the ARN of an AWS Chatbot channel configuration (Ref of AWS::Chatbot::SlackChannelConfiguration / MicrosoftTeamsChannelConfiguration)",
	_pf_csnta_doc) if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	some i, _ in object.get(input.resources[name].properties, "Targets", [])
	tt := _pf_csnlib_target_type(name, i)
	tt in {"AWSChatbotSlack", "AWSChatbotMicrosoftTeams"}
	_pf_csnta_topic(_pf_csnta_addr(name, i))
}

violation contains make_diag_full("pf-codestar-notification-target-address-type", "ERROR", name,
	sprintf("Properties.Targets.%d.TargetAddress", [i]),
	sprintf("Target %d has TargetAddress '%s', which is not an ARN; CodeStar Notifications rejects it with \"the target ARN is not valid\"", [i, a]),
	"Give the SNS topic's ARN (Ref of an AWS::SNS::Topic returns it), not its name",
	_pf_csnta_doc) if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	some i, _ in object.get(input.resources[name].properties, "Targets", [])
	_pf_csnlib_target_type(name, i) == "SNS"
	a := _pf_lit(name, sprintf("Properties.Targets.%d.TargetAddress", [i]))
	is_string(a)
	not startswith(a, "arn:")
}
