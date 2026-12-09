package cdk_preflight

import rego.v1

# data.cdk_preflight.deploy_account is injected only in enforce mode with a
# concrete account; the rule skips otherwise.

violation contains make_diag_full("pf-cognito-email-sourcearn-account", "ERROR", name,
	"Properties.EmailConfiguration.SourceArn",
	sprintf("EmailConfiguration.SourceArn is in account %v but the pool deploys to %v; the pool create fails with \"Email arn does not belong to your account.\"", [a, acct]),
	"Use an SES identity from the same account as the user pool",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cognito-userpool.html") if {
	some name in resources_of_type("AWS::Cognito::UserPool")
	acct := data.cdk_preflight.deploy_account
	is_string(acct)
	arn := resolve(name, "Properties.EmailConfiguration.SourceArn")
	a := _pf_coglib_arn_account(arn)
	a != acct
}
