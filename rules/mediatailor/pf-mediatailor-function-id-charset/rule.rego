package cdk_preflight

import rego.v1

# CreateFunction answers a FunctionId with a hyphen with "functionId can only be alphanumeric
# characters and underscores only" (bench 2026-12-05); the schema types FunctionId as a plain string.
violation contains make_diag_full("pf-mediatailor-function-id-charset", "ERROR", name,
	"Properties.FunctionId",
	sprintf("FunctionId %s has a character other than a letter, a digit or an underscore; MediaTailor rejects the function", [v]),
	"Use only letters, digits and underscores in FunctionId",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-function.html") if {
	some name in resources_of_type("AWS::MediaTailor::Function")
	v := _pf_lit(name, "Properties.FunctionId")
	is_string(v)
	not regex.match(`^[A-Za-z0-9_]+$`, v)
}
