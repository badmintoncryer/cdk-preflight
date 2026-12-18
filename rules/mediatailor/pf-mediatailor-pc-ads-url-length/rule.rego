package cdk_preflight

import rego.v1

# Registry schema prose: AdDecisionServerUrl "The maximum length is 25,000 characters." (no maxLength in the
# schema). PutPlaybackConfiguration: "AdDecisionServerUrl length cannot exceed 25000." (api-probe 2026-12-17).
violation contains make_diag_full("pf-mediatailor-pc-ads-url-length", "ERROR", name,
	"Properties.AdDecisionServerUrl",
	sprintf("AdDecisionServerUrl is %d characters; MediaTailor rejects a URL longer than 25,000", [count(v)]),
	"Shorten AdDecisionServerUrl to 25,000 characters or fewer; move static parameters into AdDecisionServerConfiguration.HttpRequest (POST Body or Headers)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-playbackconfiguration.html") if {
	some name in resources_of_type("AWS::MediaTailor::PlaybackConfiguration")
	v := _pf_lit(name, "Properties.AdDecisionServerUrl")
	is_string(v)
	count(v) > 25000
}
