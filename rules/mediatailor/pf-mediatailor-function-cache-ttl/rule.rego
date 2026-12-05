package cdk_preflight

import rego.v1

# Cache.TtlMaximumSeconds: "This value must be greater than or equal to TtlMinimumSeconds."
# (registry schema prose; the schema bounds each to minimum 1 only).
_pf_mtfct_configs := ["HttpRequestConfiguration", "AwsServiceRequestConfiguration", "VastRequestConfiguration"]

violation contains make_diag_full("pf-mediatailor-function-cache-ttl", "ERROR", name,
	sprintf("Properties.%s.Cache.TtlMaximumSeconds", [cfg]),
	sprintf("Cache.TtlMaximumSeconds %v is below TtlMinimumSeconds %v; MediaTailor rejects the function", [mx, mn]),
	"Set TtlMaximumSeconds to TtlMinimumSeconds or more",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-function.html") if {
	some name in resources_of_type("AWS::MediaTailor::Function")
	some cfg in _pf_mtfct_configs
	mn := _pf_tonum(_pf_lit(name, sprintf("Properties.%s.Cache.TtlMinimumSeconds", [cfg])))
	mx := _pf_tonum(_pf_lit(name, sprintf("Properties.%s.Cache.TtlMaximumSeconds", [cfg])))
	mx < mn
}
