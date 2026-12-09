package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cognito-username-attributes-enum", "ERROR", name,
	sprintf("Properties.UsernameAttributes.%d", [a.index]),
	sprintf("UsernameAttributes has '%s'; the pool create fails with \"Member must satisfy enum value set: [phone_number, email]\" (preferred_username is an alias attribute, not a username attribute)", [v]),
	"Keep UsernameAttributes to email and/or phone_number; put preferred_username in AliasAttributes instead",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cognito-userpool.html") if {
	some name in resources_of_type("AWS::Cognito::UserPool")
	some a in flatten_list(name, "Properties.UsernameAttributes")
	v := a.value
	is_string(v)
	not v in {"email", "phone_number"}
}
