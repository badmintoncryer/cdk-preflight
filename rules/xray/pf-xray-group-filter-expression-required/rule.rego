package cdk_preflight

import rego.v1

# The registry schema leaves FilterExpression optional, but CreateGroup refuses a group without one
# ("Filter Expression is empty"), and the handler sends the request as written.
violation contains make_diag_full("pf-xray-group-filter-expression-required", "ERROR", name,
	"Properties.FilterExpression",
	"FilterExpression is not set; CreateGroup fails with \"Filter Expression is empty\" (the CloudFormation schema marks it optional)",
	"Set FilterExpression to the trace filter that defines the group, for example service(\"my-service\"); X-Ray has no group without a filter, and the built-in Default group already covers every trace",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-xray-group.html") if {
	some name in resources_of_type("AWS::XRay::Group")
	props := _pf_xraylib_props(name)
	not _pf_xraylib_has(props, "FilterExpression")
}

violation contains make_diag_full("pf-xray-group-filter-expression-required", "ERROR", name,
	"Properties.FilterExpression",
	"FilterExpression is an empty string; CreateGroup fails with \"Filter Expression is empty\"",
	"Set FilterExpression to the trace filter that defines the group, for example service(\"my-service\"); X-Ray has no group without a filter, and the built-in Default group already covers every trace",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-xray-group.html") if {
	some name in resources_of_type("AWS::XRay::Group")
	_pf_lit(name, "Properties.FilterExpression") == ""
}
