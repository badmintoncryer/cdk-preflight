package cdk_preflight

import rego.v1

_pf_cfgsrr_err := "the aggregator create fails with \"Your request does not specify any regions.\""

# AllAwsRegions is omitted or a literal false (a Ref to a parameter stays out).
_pf_cfgsrr_not_all(name, i, s) if not _pf_cfglib_present(s, "AllAwsRegions")

_pf_cfgsrr_not_all(name, i, s) if {
	_pf_lit(name, sprintf("Properties.AccountAggregationSources.%d.AllAwsRegions", [i])) in {false, "false"}
}

# AwsRegions is omitted or a literal empty list.
_pf_cfgsrr_no_regions(s) if not _pf_cfglib_present(s, "AwsRegions")

_pf_cfgsrr_no_regions(s) if {
	r := s.AwsRegions
	is_array(r)
	count(r) == 0
}

violation contains make_diag_full("pf-config-aggregator-source-regions-required", "ERROR", name,
	sprintf("Properties.AccountAggregationSources[%d]", [i]),
	sprintf("AccountAggregationSources[%d] has neither AwsRegions nor AllAwsRegions: true; %s", [i, _pf_cfgsrr_err]),
	"Set AwsRegions to the Regions to aggregate, or AllAwsRegions: true (not both)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-config-configurationaggregator-accountaggregationsource.html") if {
	some name in resources_of_type("AWS::Config::ConfigurationAggregator")
	srcs := _pf_cfglib_list(_pf_cfglib_props(name), "AccountAggregationSources")
	some i, s in srcs
	is_object(s)
	not _pf_cfglib_conditional(s)
	_pf_cfgsrr_not_all(name, i, s)
	_pf_cfgsrr_no_regions(s)
}
