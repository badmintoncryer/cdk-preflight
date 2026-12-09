package cdk_preflight

import rego.v1

# Stopgap for the engine's W3030 (upstream: pending-engine). The schema closes Protocol with
# the enum [http, https] in both RedirectRule and RedirectAllRequestsTo, the bundled engine
# reports a value outside it ("HTTP", "Https") only as a warning, and CloudFormation's
# property validation stops the deploy with "HTTP is not a valid enum value. Supported
# values: [http, https]" (measured 2026-12-09 us-east-1). The set is the schema's own enum,
# two members, closed by the HTTP protocol names.

_pf_s3wproto_fix := "Write the protocol in lower case: http or https"

_pf_s3wproto_bad(v) if {
	is_string(v)
	_pf_is_lit(v)
	not v in {"http", "https"}
}

violation contains make_diag_full("pf-s3-website-protocol-enum", "ERROR", name,
	sprintf("Properties.WebsiteConfiguration.RoutingRules.%d.RedirectRule.Protocol", [r.index]),
	sprintf("RedirectRule.Protocol '%s' is not http or https; CloudFormation rejects it (the values are case-sensitive)", [v]),
	_pf_s3wproto_fix,
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-redirectrule.html") if {
	some name in resources_of_type("AWS::S3::Bucket")
	some r in flatten_list(name, "Properties.WebsiteConfiguration.RoutingRules")
	is_object(r.value)
	rr := object.get(r.value, "RedirectRule", {})
	v := _pf_oval(rr, "Protocol")
	_pf_s3wproto_bad(v)
}

violation contains make_diag_full("pf-s3-website-protocol-enum", "ERROR", name,
	"Properties.WebsiteConfiguration.RedirectAllRequestsTo.Protocol",
	sprintf("RedirectAllRequestsTo.Protocol '%s' is not http or https; CloudFormation rejects it (the values are case-sensitive)", [v]),
	_pf_s3wproto_fix,
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-redirectallrequeststo.html") if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := _pf_lit(name, "Properties.WebsiteConfiguration.RedirectAllRequestsTo.Protocol")
	_pf_s3wproto_bad(v)
}
