package cdk_preflight

import rego.v1

_pf_cfgsid_err := "the rule create fails with \"A source identifier should be provided.\""

# AWS: the managed rule's identifier (S3_BUCKET_VERSIONING_ENABLED, ...).
violation contains make_diag_full("pf-config-rule-source-identifier-required", "ERROR", name,
	"Properties.Source.SourceIdentifier",
	sprintf("Source.Owner is AWS without SourceIdentifier; %s", [_pf_cfgsid_err]),
	"Set Source.SourceIdentifier to the managed rule identifier, for example S3_BUCKET_VERSIONING_ENABLED (the list is in the AWS Config Developer Guide under 'List of AWS Config Managed Rules')",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-config-configrule-source.html") if {
	some name in resources_of_type("AWS::Config::ConfigRule")
	_pf_cfglib_owner(name) == "AWS"
	not _pf_cfglib_present(_pf_cfglib_source(name), "SourceIdentifier")
}

# CUSTOM_LAMBDA: the ARN of the function that evaluates the rule.
violation contains make_diag_full("pf-config-rule-source-identifier-required", "ERROR", name,
	"Properties.Source.SourceIdentifier",
	sprintf("Source.Owner is CUSTOM_LAMBDA without SourceIdentifier; %s", [_pf_cfgsid_err]),
	"Set Source.SourceIdentifier to the evaluating Lambda function's ARN (Fn::GetAtt <Function>.Arn) and grant config.amazonaws.com lambda:InvokeFunction on it",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-config-configrule-source.html") if {
	some name in resources_of_type("AWS::Config::ConfigRule")
	_pf_cfglib_owner(name) == "CUSTOM_LAMBDA"
	not _pf_cfglib_present(_pf_cfglib_source(name), "SourceIdentifier")
}
