package cdk_preflight

import rego.v1

# Cache.TtlMaximumSeconds: "This value must be greater than or equal to TtlMinimumSeconds."
# (registry schema prose; the schema bounds each to minimum 1 only). Measured on HTTP_REQUEST
# functions only, so the AWS_SERVICE_REQUEST and VAST_REQUEST caches are left alone.

violation contains make_diag_full("pf-mediatailor-function-cache-ttl", "ERROR", name,
	"Properties.HttpRequestConfiguration.Cache.TtlMaximumSeconds",
	sprintf("Cache.TtlMaximumSeconds %v is below TtlMinimumSeconds %v; MediaTailor rejects the function", [mx, mn]),
	"Set TtlMaximumSeconds to TtlMinimumSeconds or more",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-function.html") if {
	some name in resources_of_type("AWS::MediaTailor::Function")
	_pf_lit(name, "Properties.FunctionType") == "HTTP_REQUEST"
	mn := _pf_tonum(_pf_lit(name, "Properties.HttpRequestConfiguration.Cache.TtlMinimumSeconds"))
	mx := _pf_tonum(_pf_lit(name, "Properties.HttpRequestConfiguration.Cache.TtlMaximumSeconds"))
	mx < mn
}
