package cdk_preflight

import rego.v1

# ElasticChannelConfiguration: "An elastic channel must use RESTRICTED mode" (registry schema prose). An
# omitted Mode is accepted: CreateChannel took an elastic channel without one (2026-12-22).
violation contains make_diag_full("pf-chime-channel-elastic-restricted", "ERROR", name,
	"Properties.Mode",
	"ElasticChannelConfiguration is set but Mode is UNRESTRICTED; an elastic channel only runs in RESTRICTED mode",
	"Set Mode to RESTRICTED (moderators then add the members), or remove ElasticChannelConfiguration to keep an open channel",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-chime-channel.html") if {
	some name in resources_of_type("AWS::Chime::Channel")
	_pf_chimelib_elastic(name)
	_pf_lit(name, "Properties.Mode") == "UNRESTRICTED"
}
