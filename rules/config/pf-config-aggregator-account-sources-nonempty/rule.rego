package cdk_preflight

import rego.v1

_pf_cfgasn_err := "the aggregator create fails: an empty list is no aggregation source at all"

violation contains make_diag_full("pf-config-aggregator-account-sources-nonempty", "ERROR", name,
	"Properties.AccountAggregationSources",
	sprintf("AccountAggregationSources is an empty list and there is no OrganizationAggregationSource; %s", [_pf_cfgasn_err]),
	"Add at least one source with AccountIds and AwsRegions (or AllAwsRegions: true), or use OrganizationAggregationSource instead",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-config-configurationaggregator.html") if {
	some name in resources_of_type("AWS::Config::ConfigurationAggregator")
	p := _pf_cfglib_props(name)
	srcs := p.AccountAggregationSources
	is_array(srcs)
	count(srcs) == 0
	not _pf_cfglib_present(p, "OrganizationAggregationSource")
}
