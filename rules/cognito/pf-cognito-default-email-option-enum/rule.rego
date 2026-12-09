package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cognito-default-email-option-enum", "ERROR", name,
	"Properties.VerificationMessageTemplate.DefaultEmailOption",
	sprintf("VerificationMessageTemplate.DefaultEmailOption is '%s'; the pool create fails with \"Member must satisfy enum value set: [CONFIRM_WITH_CODE, CONFIRM_WITH_LINK]\" (the value is case-sensitive)", [v]),
	"Use CONFIRM_WITH_CODE or CONFIRM_WITH_LINK",
	"https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_VerificationMessageTemplateType.html") if {
	some name in resources_of_type("AWS::Cognito::UserPool")
	v := resolve(name, "Properties.VerificationMessageTemplate.DefaultEmailOption")
	is_string(v)
	not v in {"CONFIRM_WITH_CODE", "CONFIRM_WITH_LINK"}
}
