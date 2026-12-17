package cdk_preflight

import rego.v1

# The engine knows the enum and reports it only as a warning (W3030), so nothing
# stops the deploy; stopgap until it is an error (upstream: pending-engine).
violation contains make_diag_full("pf-synthetics-canary-browser-type-enum", "ERROR", name,
	sprintf("Properties.BrowserConfigs.%d.BrowserType", [i]),
	sprintf("BrowserConfigs[%d].BrowserType is '%s'; only CHROME or FIREFOX (upper case) is allowed, and CloudFormation stops the create with \"failed validation constraint for keyword [enum]\"", [i, v]),
	"Write CHROME or FIREFOX",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-synthetics-canary-browserconfig.html") if {
	some name in resources_of_type("AWS::Synthetics::Canary")
	b := object.get(_pf_synlib_props(name), "BrowserConfigs", null)
	is_array(b)
	some i, c in b
	is_object(c)
	v := object.get(c, "BrowserType", null)
	is_string(v)
	not v in {"CHROME", "FIREFOX"}
}
