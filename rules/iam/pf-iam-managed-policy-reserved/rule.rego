package cdk_preflight

import rego.v1

# AWS managed policies under the /aws-service-role/ path belong to service-linked
# roles: IAM refuses to attach them to any role, user or group a template creates
# ("Cannot attach AWS reserved policy to an IAM role"). The /service-role/ path
# (AWSLambdaBasicExecutionRole and friends) is a different one and attaches fine.
_pf_iammpr_types := {"AWS::IAM::Role": "role", "AWS::IAM::User": "user", "AWS::IAM::Group": "group"}

violation contains make_diag_full("pf-iam-managed-policy-reserved", "ERROR", name,
	sprintf("Properties.ManagedPolicyArns.%d", [it.index]),
	sprintf("'%s' is an AWS reserved policy of a service-linked role; IAM refuses to attach it to a %s (\"Cannot attach AWS reserved policy to an IAM %s\")", [v, word, word]),
	"Remove it from ManagedPolicyArns. If the service needs that role, let the service create its service-linked role, or declare AWS::IAM::ServiceLinkedRole; to grant the same permissions to your own role, copy the statements into a customer managed policy (AWS::IAM::ManagedPolicy)",
	"https://docs.aws.amazon.com/IAM/latest/UserGuide/using-service-linked-roles.html") if {
	some t, word in _pf_iammpr_types
	some name in resources_of_type(t)
	some it in flatten_list(name, "Properties.ManagedPolicyArns")
	v := _pf_lit(name, sprintf("Properties.ManagedPolicyArns.%d", [it.index]))
	is_string(v)
	regex.match(`^arn:aws[a-z-]*:iam::aws:policy/aws-service-role/`, v)
}
