package cdk_preflight

import rego.v1

# X-Ray reserves the name of the built-in Default group in any letter case (CreateGroup refused both
# "Default" and "default" with "'Default' is a reserved group name").
violation contains make_diag_full("pf-xray-group-name-reserved-default", "ERROR", name,
	"Properties.GroupName",
	msg,
	"Choose another GroupName; every account already has the built-in Default group, which matches all traces, so a group with that name in any letter case is refused",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-xray-group.html") if {
	some name in resources_of_type("AWS::XRay::Group")
	v := _pf_lit(name, "Properties.GroupName")
	is_string(v)
	lower(v) == "default"
	msg := sprintf("GroupName is '%s'; CreateGroup fails with \"'Default' is a reserved group name\" (the check ignores letter case)", [v])
}
