package cdk_preflight

import rego.v1

# StreamViewType is a plain string in the registry schema (no enum); CreateTable rejects
# anything but the four upper-case values (emulator sweep 2026-12-09, confirmed on AWS).
violation contains make_diag_full("pf-dynamodb-stream-view-type", "ERROR", name,
	"Properties.StreamSpecification.StreamViewType",
	sprintf("StreamViewType '%s' is not a stream view type; CreateTable accepts only KEYS_ONLY, NEW_IMAGE, OLD_IMAGE or NEW_AND_OLD_IMAGES", [v]),
	"Use KEYS_ONLY, NEW_IMAGE, OLD_IMAGE or NEW_AND_OLD_IMAGES",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-streamspecification.html") if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	v := _pf_lit(name, "Properties.StreamSpecification.StreamViewType")
	is_string(v)
	not v in {"KEYS_ONLY", "NEW_IMAGE", "OLD_IMAGE", "NEW_AND_OLD_IMAGES"}
}
