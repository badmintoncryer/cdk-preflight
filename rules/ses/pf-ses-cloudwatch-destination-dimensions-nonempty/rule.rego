package cdk_preflight

import rego.v1

# スキーマは CloudWatchDestination.DimensionConfigurations を任意の配列にしている（required も minItems も無い）。
# SES v2 は空の一覧も省略も同じ文で拒む（api 2026-12-17 us-east-1: CloudWatchDestination {} と DimensionConfigurations []
# のどちらも "CloudWatch metrics dimension configuration list cannot be empty."）。CloudFormation 経由では、空の一覧はその文、
# 省略はハンドラーの InternalFailure（"Internal error. Check CloudWatch logs for details."）で落ちる（bench 2026-12-17 us-east-1）。
_pf_sescwdims_dest(name) := cw if {
	props := input.resources[name].properties
	is_object(props)
	ed := object.get(props, "EventDestination", null)
	is_object(ed)
	not _pf_sesrx_marker(ed)
	cw := object.get(ed, "CloudWatchDestination", null)
	is_object(cw)
	not _pf_sesrx_marker(cw)
}

violation contains make_diag_full("pf-ses-cloudwatch-destination-dimensions-nonempty", "ERROR", name,
	"Properties.EventDestination.CloudWatchDestination.DimensionConfigurations",
	"CloudWatchDestination.DimensionConfigurations is an empty list; the stack fails with \"CloudWatch metrics dimension configuration list cannot be empty.\"",
	"Add at least one dimension (DimensionName, DimensionValueSource messageTag / emailHeader / linkTag, DefaultDimensionValue); SES publishes CloudWatch metrics only per dimension",
	"https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_CloudWatchDestination.html") if {
	some name in resources_of_type("AWS::SES::ConfigurationSetEventDestination")
	dc := object.get(_pf_sescwdims_dest(name), "DimensionConfigurations", null)
	is_array(dc)
	count(dc) == 0
}

violation contains make_diag_full("pf-ses-cloudwatch-destination-dimensions-nonempty", "ERROR", name,
	"Properties.EventDestination.CloudWatchDestination",
	"CloudWatchDestination has no DimensionConfigurations; the stack fails with \"Internal error. Check CloudWatch logs for details.\" (HandlerErrorCode InternalFailure; the SES API itself says the dimension list cannot be empty)",
	"Add DimensionConfigurations with at least one dimension (DimensionName, DimensionValueSource messageTag / emailHeader / linkTag, DefaultDimensionValue)",
	"https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_CloudWatchDestination.html") if {
	some name in resources_of_type("AWS::SES::ConfigurationSetEventDestination")
	object.get(_pf_sescwdims_dest(name), "DimensionConfigurations", "__pf_absent") == "__pf_absent"
}
