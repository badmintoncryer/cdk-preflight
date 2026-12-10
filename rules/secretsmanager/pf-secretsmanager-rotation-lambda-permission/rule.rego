package cdk_preflight

import rego.v1

# RotateSecret checks that Secrets Manager may invoke the rotation function before it
# accepts the schedule, so a RotationSchedule whose RotationLambdaARN is a function of
# this template, with no AWS::Lambda::Permission here letting secretsmanager.amazonaws.com
# invoke it, fails CREATE with AccessDeniedException. A function of another template or
# account (a literal ARN) is not judged. WARN: on an update, a permission added to an
# existing function outside this template would let the call through, which the template
# cannot show.
violation contains make_diag_full("pf-secretsmanager-rotation-lambda-permission", "WARN", name,
	"Properties.RotationLambdaARN",
	sprintf("RotationLambdaARN is function '%s', and no AWS::Lambda::Permission in this template lets secretsmanager.amazonaws.com invoke it; RotateSecret fails with \"Secrets Manager cannot invoke the specified Lambda function. Ensure that the function policy grants access to the principal secretsmanager.amazonaws.com.\"", [fn]),
	sprintf("Add an AWS::Lambda::Permission with FunctionName %s, Action lambda:InvokeFunction and Principal secretsmanager.amazonaws.com, and make the RotationSchedule DependsOn it (CDK's secret.addRotationSchedule adds both)", [fn]),
	"https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotating-secrets-required-permissions-function.html") if {
	some name in resources_of_type("AWS::SecretsManager::RotationSchedule")
	fn := _pf_lamperm_fn(resolve(name, "Properties.RotationLambdaARN"))
	_pf_lamperm_missing(fn, "secretsmanager.amazonaws.com")
}
