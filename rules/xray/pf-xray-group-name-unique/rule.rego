package cdk_preflight

import rego.v1

# Group names are unique in an account and Region: the second of two groups with the same name in
# one template fails with "<name> already exists" while the first is created.
violation contains make_diag_full("pf-xray-group-name-unique", "ERROR", b,
	"Properties.GroupName",
	msg,
	"Give each AWS::XRay::Group in the stack its own GroupName; to show the same traces twice, one group is enough, and groups in other stacks of the same account and Region must not reuse the name either",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-xray-group.html") if {
	groups := resources_of_type("AWS::XRay::Group")
	some a in groups
	some b in groups
	a < b
	va := _pf_lit(a, "Properties.GroupName")
	is_string(va)
	_pf_lit(b, "Properties.GroupName") == va
	msg := sprintf("GroupName '%s' is also used by %s; the second CreateGroup fails with \"%s already exists\"", [va, a, va])
}
