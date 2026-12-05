package cdk_preflight

import rego.v1

# Cognito calls a user pool's Lambda triggers through the function's resource-based
# policy, and CreateUserPool does not check that one exists. A trigger that is a
# function of this template, with no AWS::Lambda::Permission here letting
# cognito-idp.amazonaws.com invoke it, deploys and then every operation that runs
# the trigger (sign-up, sign-in, ...) fails. Measured on PreSignUp; the other
# triggers are called the same way. WARN: the permission can be added outside this
# template, which the template cannot show.
_pf_cogtlp_keys := {
	"PreSignUp", "CustomMessage", "PostConfirmation", "PreAuthentication", "PostAuthentication",
	"DefineAuthChallenge", "CreateAuthChallenge", "VerifyAuthChallengeResponse",
	"PreTokenGeneration", "UserMigration",
}

violation contains make_diag_full("pf-cognito-trigger-lambda-permission", "WARN", name,
	sprintf("Properties.LambdaConfig.%s", [key]),
	sprintf("The %s trigger is function '%s', and no AWS::Lambda::Permission in this template lets cognito-idp.amazonaws.com invoke it; every operation that runs this trigger fails", [key, fn]),
	sprintf("Add an AWS::Lambda::Permission with FunctionName %s, Action lambda:InvokeFunction, Principal cognito-idp.amazonaws.com and SourceArn the user pool's ARN", [fn]),
	"https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html") if {
	some name in resources_of_type("AWS::Cognito::UserPool")
	some key in _pf_cogtlp_keys
	fn := _pf_lamperm_fn(resolve(name, sprintf("Properties.LambdaConfig.%s", [key])))
	_pf_lamperm_missing(fn, "cognito-idp.amazonaws.com")
}
