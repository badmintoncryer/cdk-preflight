package cdk_preflight

import rego.v1

# PutBucketWebsite rejects an empty HostName in both places it can appear (measured
# 2026-12-09 us-east-1): RedirectAllRequestsTo -> "A host name must be provided to redirect
# all requests", a routing rule's RedirectRule -> "The HostName cannot be blank". A single
# blank " " is accepted, so only "" is judged. The schema's `required: [HostName]` on
# RedirectAllRequestsTo is met by the empty string, so the engine stays silent.

_pf_s3whost_fix := "Set HostName to the host to redirect to, or remove it from the routing rule"

violation contains make_diag_full("pf-s3-website-hostname-blank", "ERROR", name,
	"Properties.WebsiteConfiguration.RedirectAllRequestsTo.HostName",
	"RedirectAllRequestsTo.HostName is an empty string; S3 needs a host name to redirect all requests",
	_pf_s3whost_fix,
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-redirectallrequeststo.html") if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_lit(name, "Properties.WebsiteConfiguration.RedirectAllRequestsTo.HostName") == ""
}

violation contains make_diag_full("pf-s3-website-hostname-blank", "ERROR", name,
	sprintf("Properties.WebsiteConfiguration.RoutingRules.%d.RedirectRule.HostName", [r.index]),
	"the routing rule's RedirectRule.HostName is an empty string; S3 rejects a blank host name (leave it out to stay on the same host)",
	_pf_s3whost_fix,
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-redirectrule.html") if {
	some name in resources_of_type("AWS::S3::Bucket")
	some r in flatten_list(name, "Properties.WebsiteConfiguration.RoutingRules")
	is_object(r.value)
	rr := object.get(r.value, "RedirectRule", {})
	is_object(rr)
	_pf_oval(rr, "HostName") == ""
}
