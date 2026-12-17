package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-synthetics-canary-retention-min-1-day", "ERROR", name,
	"Properties.SuccessRetentionPeriod",
	sprintf("SuccessRetentionPeriod is %v; CreateCanary keeps successful runs for at least 1 day and answers \"Value '%v' at 'successRetentionPeriodInDays' failed to satisfy constraint: Member must have value greater than or equal to 1\"", [v, v]),
	"Set SuccessRetentionPeriod to 1 or more days, or leave it out for the default of 31 days",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-synthetics-canary.html") if {
	some name in resources_of_type("AWS::Synthetics::Canary")
	v := _pf_lit(name, "Properties.SuccessRetentionPeriod")
	_pf_tonum(v) < 1
}

violation contains make_diag_full("pf-synthetics-canary-retention-min-1-day", "ERROR", name,
	"Properties.FailureRetentionPeriod",
	sprintf("FailureRetentionPeriod is %v; CreateCanary keeps failed runs for at least 1 day and answers \"Value '%v' at 'failureRetentionPeriodInDays' failed to satisfy constraint: Member must have value greater than or equal to 1\"", [v, v]),
	"Set FailureRetentionPeriod to 1 or more days, or leave it out for the default of 31 days",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-synthetics-canary.html") if {
	some name in resources_of_type("AWS::Synthetics::Canary")
	v := _pf_lit(name, "Properties.FailureRetentionPeriod")
	_pf_tonum(v) < 1
}
