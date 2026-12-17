package cdk_preflight

import rego.v1

_pf_cfgses_err := "the rule create fails: aws.config is the only event source a Config rule takes"

violation contains make_diag_full("pf-config-rule-source-detail-event-source", "ERROR", name,
	sprintf("Properties.Source.SourceDetails[%d].EventSource", [it.index]),
	sprintf("SourceDetails[%d].EventSource is \"%s\"; %s", [it.index, es, _pf_cfgses_err]),
	"Set EventSource to aws.config; a rule that should react to another service's events is a CUSTOM_LAMBDA rule triggered by configuration changes of that resource type",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_SourceDetail.html") if {
	some name in resources_of_type("AWS::Config::ConfigRule")
	some it in flatten_list(name, "Properties.Source.SourceDetails")
	es := _pf_lit(name, sprintf("Properties.Source.SourceDetails.%d.EventSource", [it.index]))
	is_string(es)
	es != "aws.config"
}
