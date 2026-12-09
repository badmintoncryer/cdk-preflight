package cdk_preflight

import rego.v1

_pf_s3wri_fix := "Add WebsiteConfiguration.IndexDocument next to the routing rules"

_pf_s3wri_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-routingrule.html"

_pf_s3wri_has_index(name) if {
	is_string(resolve(name, "Properties.WebsiteConfiguration.IndexDocument"))
}

_pf_s3wri_has_index(name) if _pf_unknown(name, "Properties.WebsiteConfiguration.IndexDocument")

violation contains make_diag_full("pf-s3-website-routing-rules-need-index", "ERROR", name,
	"Properties.WebsiteConfiguration.RoutingRules",
	"the website configuration declares RoutingRules without an IndexDocument; PutBucketWebsite requires one",
	_pf_s3wri_fix, _pf_s3wri_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_unconditional_list(name, "Properties.WebsiteConfiguration.RoutingRules")
	count(flatten_list(name, "Properties.WebsiteConfiguration.RoutingRules")) > 0
	not _pf_s3wri_has_index(name)
}

# A website configuration without RoutingRules hits the same check: unless it redirects all
# requests, CloudFormation's S3 handler needs an IndexDocument ({} or ErrorDocument alone ->
# "Property IndexDocument cannot be empty.", measured 2026-12-09 us-east-1). The value must be
# a literal object, so a Ref, Fn::GetAtt or Fn::If over the whole configuration stays silent.
_pf_s3wri_literal_ws(name) if {
	ws := input.resources[name].properties.WebsiteConfiguration
	is_object(ws)
	not _pf_marker(ws)
	object.get(ws, "__conditional", "__pf_absent") == "__pf_absent"
	object.get(ws, "__kind", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-s3-website-routing-rules-need-index", "ERROR", name,
	"Properties.WebsiteConfiguration",
	"the website configuration has neither an IndexDocument nor RedirectAllRequestsTo; S3 needs one of them",
	"Add WebsiteConfiguration.IndexDocument, or RedirectAllRequestsTo to redirect every request",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-websiteconfiguration.html") if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_s3wri_literal_ws(name)
	count(flatten_list(name, "Properties.WebsiteConfiguration.RoutingRules")) == 0
	not _pf_raw_present(name, "Properties.WebsiteConfiguration.IndexDocument")
	not _pf_raw_present(name, "Properties.WebsiteConfiguration.RedirectAllRequestsTo")
}
