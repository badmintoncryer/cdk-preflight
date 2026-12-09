package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cognito-email-sending-account-enum", "ERROR", name,
	"Properties.EmailConfiguration.EmailSendingAccount",
	sprintf("EmailConfiguration.EmailSendingAccount is '%s'; the pool create fails with \"Member must satisfy enum value set: [DEVELOPER, COGNITO_DEFAULT]\" (the value is case-sensitive)", [v]),
	"Use COGNITO_DEFAULT or DEVELOPER",
	"https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_EmailConfigurationType.html") if {
	some name in resources_of_type("AWS::Cognito::UserPool")
	v := resolve(name, "Properties.EmailConfiguration.EmailSendingAccount")
	is_string(v)
	not v in {"COGNITO_DEFAULT", "DEVELOPER"}
}
