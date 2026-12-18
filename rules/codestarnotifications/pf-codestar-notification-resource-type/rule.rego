package cdk_preflight

import rego.v1

# CreateNotificationRule: "The resource ARN is not valid. The ARN must be a supported AWS CodeStar
# Notifications resource type. Valid resource types include AWS CodeBuild, AWS CodeCommit, AWS
# CodeDeploy and AWS CodePipeline resources."
_pf_csnrt_what(name) := sprintf("an ARN of service %s", [s]) if {
	s := _pf_csnlib_arn_part(resolve(name, "Properties.Resource"), 2)
	not s in _pf_csnlib_kinds
}

# A reference to an AWS resource in the template of another service (Ref of an SNS topic returns
# its ARN). Custom resources are left out: they can return any ARN.
_pf_csnrt_what(name) := sprintf("%s (%s)", [id, tp]) if {
	id := _pf_csnlib_ref(resolve(name, "Properties.Resource"))
	some tp in {"AWS::SNS::Topic", "AWS::SQS::Queue", "AWS::Lambda::Function", "AWS::S3::Bucket", "AWS::Events::Rule", "AWS::StepFunctions::StateMachine", "AWS::ECR::Repository"}
	_pf_csnlib_is_type(id, tp)
}

violation contains make_diag_full("pf-codestar-notification-resource-type", "ERROR", name,
	"Properties.Resource",
	sprintf("Resource is %s; CodeStar Notifications attaches rules only to CodeBuild, CodeCommit, CodeDeploy and CodePipeline resources (\"The ARN must be a supported AWS CodeStar Notifications resource type\")", [w]),
	"Point Resource at the CodeBuild project, CodeCommit repository, CodeDeploy application or CodePipeline pipeline to watch; for events of other services use an EventBridge rule instead",
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_CreateNotificationRule.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	w := _pf_csnrt_what(name)
}
