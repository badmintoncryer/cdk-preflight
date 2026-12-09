package cdk_preflight

import rego.v1

# An alarm's SNS, Lambda, Systems Manager and Auto Scaling actions must be in
# the alarm's own Region: PutMetricAlarm rejects any other with "Invalid region
# <r> specified. Only <deploy region> is supported." The EC2 automate actions
# have their own rule (pf-cloudwatch-alarm-ec2-action-region). Needs the deploy
# Region (enforce mode with a concrete stack env).
_pf_cwactregion_services := {"sns", "lambda", "ssm", "autoscaling"}

violation contains make_diag_full("pf-cloudwatch-alarm-action-region", "ERROR", name, sprintf("Properties.%s", [key]),
	sprintf("%s names a %s ARN in %s but the stack deploys to %s; PutMetricAlarm fails with \"Invalid region %s specified. Only %s is supported.\"", [key, parts[2], parts[3], region, parts[3], region]),
	"Point the action at a topic, function, OpsItem or scaling policy in the alarm's Region (build the ARN with ${AWS::Region})",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html") if {
	region := data.cdk_preflight.deploy_region
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	some key in _pf_cwlib_action_keys
	some item in flatten_list(name, sprintf("Properties.%s", [key]))
	parts := _pf_cwlib_arn(item.value)
	parts[2] in _pf_cwactregion_services
	parts[3] != ""
	parts[3] != region
}
