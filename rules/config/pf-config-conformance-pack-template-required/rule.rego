package cdk_preflight

import rego.v1

_pf_cfgptr_err := "the conformance pack create fails: a pack is created from its template"

violation contains make_diag_full("pf-config-conformance-pack-template-required", "ERROR", name,
	"Properties",
	sprintf("the conformance pack has none of TemplateBody, TemplateS3Uri or TemplateSSMDocumentDetails; %s", [_pf_cfgptr_err]),
	"Set exactly one of TemplateBody (the pack template inline), TemplateS3Uri (s3://bucket/key in the same Region) or TemplateSSMDocumentDetails",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-config-conformancepack.html") if {
	some name in resources_of_type("AWS::Config::ConformancePack")
	p := _pf_cfglib_props(name)
	not _pf_cfglib_present(p, "TemplateBody")
	not _pf_cfglib_present(p, "TemplateS3Uri")
	not _pf_cfglib_present(p, "TemplateSSMDocumentDetails")
}
