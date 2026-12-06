package cdk_preflight

import rego.v1

# HttpRequestConfiguration.RequestTimeoutMilliseconds: "Maximum value is 2000." (registry schema
# prose; unlike the AWS_SERVICE_REQUEST and VAST_REQUEST configurations, the schema gives this one
# no maximum).
violation contains make_diag_full("pf-mediatailor-function-http-timeout", "ERROR", name,
	"Properties.HttpRequestConfiguration.RequestTimeoutMilliseconds",
	sprintf("RequestTimeoutMilliseconds %v exceeds 2000; MediaTailor rejects the function", [n]),
	"Set RequestTimeoutMilliseconds to 2000 or less",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-function.html") if {
	some name in resources_of_type("AWS::MediaTailor::Function")
	_pf_lit(name, "Properties.FunctionType") == "HTTP_REQUEST"
	n := _pf_tonum(_pf_lit(name, "Properties.HttpRequestConfiguration.RequestTimeoutMilliseconds"))
	n > 2000
}
